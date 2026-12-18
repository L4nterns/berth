use crate::crypto::{hash_password, random_token, sha256_hex, MasterKey};
use anyhow::{anyhow, Context, Result};
use berth_common::{
    constant_time_eq, format_app_domain, format_public_url, normalize_oci_arch, normalize_oci_os,
    validate_domain_pattern, validate_hostname, wildcard_domain_for_pattern, AccessLevel,
    AgentGuardrails, AgentKeyView, AppEnvEntry, AppRouteView, AppView, AuditLogPage, AuditLogView,
    BlobKind, GatewayPublicSummary, HealthMode, KnownAppState, NodeCapabilities, NodeImageLayer,
    NodeImageManifest, NodeView, ReleaseView, RouteEntry, TokenKind, BERTH_IMAGE_PREFIX,
    DEFAULT_ALLOWED_IMAGES, NO_ALLOWED_NODES_SENTINEL,
};
use chrono::{DateTime, Duration, Utc};
use rusqlite::{params, Connection, ErrorCode, OptionalExtension, TransactionBehavior};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::Path;
use std::sync::{Arc, Mutex};
use uuid::Uuid;

const MAX_RELEASES_PER_APP_DB: i64 = 20;

pub fn now_iso() -> String {
    Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string()
}

fn health_mode_str(mode: HealthMode) -> &'static str {
    match mode {
        HealthMode::Http => "http",
        HealthMode::Tcp => "tcp",
        HealthMode::None => "none",
    }
}

// A malformed allowlist must never turn into [] (unrestricted access).
fn json_column<T: serde::de::DeserializeOwned>(
    row: &rusqlite::Row<'_>,
    index: usize,
) -> rusqlite::Result<T> {
    let raw: String = row.get(index)?;
    serde_json::from_str(&raw).map_err(|err| {
        rusqlite::Error::FromSqlConversionFailure(index, rusqlite::types::Type::Text, Box::new(err))
    })
}

fn enum_column<T: serde::de::DeserializeOwned>(
    row: &rusqlite::Row<'_>,
    index: usize,
) -> rusqlite::Result<T> {
    let raw: String = row.get(index)?;
    let value = serde::de::value::StrDeserializer::<serde::de::value::Error>::new(&raw);
    T::deserialize(value).map_err(|err| {
        rusqlite::Error::FromSqlConversionFailure(index, rusqlite::types::Type::Text, Box::new(err))
    })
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
    domain_pattern: &str,
    app_name: &str,
) -> std::result::Result<String, StoreMutationError> {
    let domain = format_app_domain(domain_pattern, app_name);
    validate_hostname(&domain).map_err(|e| {
        StoreMutationError::BadRequest(format!("Cannot generate domain for '{app_name}': {e}"))
    })
}

fn rewrite_app_domains(
    conn: &Connection,
    domain_pattern: &str,
) -> std::result::Result<(), StoreMutationError> {
    let routes: Vec<(String, String)> = {
        let mut stmt = conn.prepare(
            "SELECT r.id, a.name
             FROM app_routes r
             JOIN apps a ON a.id = r.app_id
             ORDER BY a.name ASC, r.created_at ASC, r.rowid ASC",
        )?;
        let rows = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?;
        rows.collect::<std::result::Result<Vec<_>, _>>()?
    };
    if routes.is_empty() {
        return Ok(());
    }

    conn.execute("UPDATE app_routes SET domain = ''", [])?;

    for (route_id, app_name) in routes {
        let domain = generated_domain(domain_pattern, &app_name)?;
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

/// Computes `allowed_ports` strictly from an app's declared HTTP/WebSocket `routes`.
/// Background workers (`routes: []`) intentionally receive an empty `allowed_ports` list
/// so `berth-node` refuses any reverse-tunnel connection to them.
pub fn routing_from_records(routes: &[AppRouteDbRecord]) -> Vec<u16> {
    let mut allowed_ports = Vec::new();
    for r in routes {
        if r.container_port > 0 && !allowed_ports.contains(&r.container_port) {
            allowed_ports.push(r.container_port);
        }
    }
    allowed_ports
}

fn prune_release_rows(conn: &Connection, app_id: &str) -> Result<()> {
    conn.execute(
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

#[derive(Clone)]
pub struct Store {
    conn: Arc<Mutex<Connection>>,
    master_key: MasterKey,
}

#[derive(Debug, Clone)]
pub struct OwnerRecord {
    pub id: String,
    pub username: String,
}

#[derive(Debug, Clone)]
pub struct AgentKeyRecord {
    pub id: String,
    pub name: String,
    pub token_hash: String,
    pub access: AccessLevel,
    pub shared_apps: Vec<String>,
    pub allowed_nodes: Vec<String>,
    pub guardrails: AgentGuardrails,
    pub expires_at: Option<String>,
    pub revoked: bool,
}

impl AgentKeyRecord {
    pub fn is_expired(&self) -> bool {
        self.expires_at
            .as_deref()
            .is_some_and(|exp| exp <= now_iso().as_str())
    }
}

#[derive(Debug, Clone)]
pub struct NodeRecord {
    pub id: String,
    pub name: String,
    pub region: String,
    pub configured_runtime: String,
    pub gvisor_available: bool,
    pub runtime_enforced_sandbox: bool,
    /// Hub-persisted drain flag (mutated ONLY by Owner `PUT /api/v1/nodes/{id}/drain`).
    pub hub_drained: bool,
    /// Node-reported immutable host `--drain` flag (mutated ONLY by `Hello` / `Heartbeat`).
    pub host_drained: bool,
    /// Effective deployment readiness: `!hub_drained && !host_drained`.
    pub accepting_deploys: bool,
    pub os: String,
    pub arch: String,
    pub docker_version: String,
    pub total_memory_mb: u64,
    pub used_memory_mb: u64,
    pub cpu_cores: u32,
    pub used_cpu_percent: f64,
    pub allowed_images: Vec<String>,
    pub max_image_size_mb: u64,
    pub colocated: bool,
    pub require_gvisor: bool,
    pub enrolled_at: Option<String>,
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
    pub domain_pattern: String,
    pub public_scheme: String,
    pub public_port: u16,
    pub hub_public_url: String,
}

impl GatewaySettings {
    pub fn wildcard_domain(&self) -> String {
        wildcard_domain_for_pattern(&self.domain_pattern)
    }

    pub fn to_public_summary(&self, gateway_timeout_secs: u64) -> GatewayPublicSummary {
        GatewayPublicSummary {
            domain_pattern: self.domain_pattern.clone(),
            wildcard_domain: self.wildcard_domain(),
            gateway_public_scheme: self.public_scheme.clone(),
            gateway_public_port: self.public_port,
            hub_public_url: self.hub_public_url.clone(),
            gateway_timeout_secs,
        }
    }
}

#[derive(Debug, Clone)]
pub struct GatewayTarget {
    pub node_id: String,
    pub app_name: String,
    pub container_port: u16,
    pub status: String,
}

#[derive(Debug, Clone)]
pub struct AppRouteDbRecord {
    pub id: String,
    pub app_id: String,
    pub domain: String,
    pub container_port: u16,
    pub created_at: String,
}

#[derive(Debug, Clone)]
pub struct AppDbRecord {
    pub id: String,
    pub name: String,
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
PRAGMA synchronous = NORMAL;
PRAGMA foreign_keys = ON;
PRAGMA busy_timeout = 5000;

CREATE TABLE IF NOT EXISTS owner (
    id TEXT PRIMARY KEY,
    username TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    created_at TEXT NOT NULL,
    last_login_at TEXT
);

CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    owner_id TEXT NOT NULL REFERENCES owner(id) ON DELETE CASCADE,
    expires_at TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_sessions_owner_id ON sessions(owner_id);

CREATE TABLE IF NOT EXISTS agent_keys (
    id TEXT PRIMARY KEY,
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

CREATE TABLE IF NOT EXISTS nodes (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    region TEXT NOT NULL,
    join_token_hash TEXT UNIQUE,
    join_token_enc TEXT NOT NULL DEFAULT '',
    auth_token_hash TEXT UNIQUE,
    enrolled_at TEXT,
    configured_runtime TEXT NOT NULL DEFAULT '',
    gvisor_available INTEGER NOT NULL DEFAULT 0,
    runtime_enforced_sandbox INTEGER NOT NULL DEFAULT 0,
    hub_drained INTEGER NOT NULL DEFAULT 0,
    host_drained INTEGER NOT NULL DEFAULT 0,
    os TEXT NOT NULL DEFAULT '',
    arch TEXT NOT NULL DEFAULT '',
    docker_version TEXT NOT NULL DEFAULT '',
    total_memory_mb INTEGER NOT NULL DEFAULT 0,
    used_memory_mb INTEGER NOT NULL DEFAULT 0,
    cpu_cores INTEGER NOT NULL DEFAULT 0,
    used_cpu_percent REAL NOT NULL DEFAULT 0.0,
    allowed_images_json TEXT NOT NULL DEFAULT '["docker.io","ghcr.io","quay.io","gcr.io","mcr.microsoft.com","public.ecr.aws"]',
    max_image_size_mb INTEGER NOT NULL DEFAULT 2048,
    colocated INTEGER NOT NULL DEFAULT 0,
    require_gvisor INTEGER NOT NULL DEFAULT 0,
    last_seen_at TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS apps (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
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
    readonly_rootfs INTEGER NOT NULL DEFAULT 0,
    egress_disabled INTEGER NOT NULL DEFAULT 1,
    persistent_data INTEGER NOT NULL DEFAULT 0,
    upstream_ip TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_apps_node_id ON apps(node_id);
CREATE INDEX IF NOT EXISTS idx_apps_agent_key_id ON apps(agent_key_id);

CREATE TABLE IF NOT EXISTS app_routes (
    id TEXT PRIMARY KEY,
    app_id TEXT NOT NULL UNIQUE REFERENCES apps(id) ON DELETE CASCADE,
    domain TEXT NOT NULL DEFAULT '',
    container_port INTEGER NOT NULL,
    created_at TEXT NOT NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_app_routes_domain
ON app_routes(domain)
WHERE domain != '';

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

CREATE TRIGGER IF NOT EXISTS cap_audit_logs AFTER INSERT ON audit_logs
WHEN NEW.id > 10000
BEGIN
    DELETE FROM audit_logs WHERE id <= NEW.id - 10000;
END;

CREATE TABLE IF NOT EXISTS hub_settings (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    domain_pattern TEXT NOT NULL DEFAULT '',
    gateway_public_scheme TEXT NOT NULL DEFAULT 'https',
    gateway_public_port INTEGER NOT NULL DEFAULT 0,
    hub_public_url TEXT NOT NULL DEFAULT '',
    updated_at TEXT NOT NULL DEFAULT ''
);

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

INSERT OR IGNORE INTO hub_settings (id, domain_pattern, hub_public_url) VALUES (1, '', '');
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
            std::fs::set_permissions(db_path, mode.clone())?;
            for suffix in ["-wal", "-shm"] {
                let mut sidecar = db_path.as_os_str().to_os_string();
                sidecar.push(suffix);
                let sidecar_path = std::path::PathBuf::from(sidecar);
                if sidecar_path.exists() {
                    if let Err(error) = std::fs::set_permissions(&sidecar_path, mode.clone()) {
                        if error.kind() != std::io::ErrorKind::NotFound {
                            return Err(error.into());
                        }
                    }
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
    pub fn ensure_test_admin(&self) -> OwnerRecord {
        if let Ok(Some(o)) = self.get_owner() {
            return o;
        }
        self.init_admin_if_empty("admin", "admin-test-pass-123", "https://berth.example.test")
            .unwrap()
            .unwrap()
    }

    // -- Single Owner & Sessions ----------------------------------------------

    pub fn has_owner(&self) -> Result<bool> {
        let conn = self.conn.lock().unwrap();
        let count: i64 = conn.query_row("SELECT COUNT(*) FROM owner", [], |r| r.get(0))?;
        Ok(count > 0)
    }

    #[cfg(test)]
    pub fn get_owner(&self) -> Result<Option<OwnerRecord>> {
        let conn = self.conn.lock().unwrap();
        conn.query_row(
            "SELECT id, username FROM owner ORDER BY created_at ASC LIMIT 1",
            [],
            row_to_owner,
        )
        .optional()
        .map_err(Into::into)
    }

    /// Atomically creates the single Owner account if and only if the `owner` table is empty,
    /// and persists the required console public URL in the same transaction.
    pub fn init_admin_if_empty(
        &self,
        username: &str,
        password: &str,
        hub_public_url: &str,
    ) -> Result<Option<OwnerRecord>> {
        self.init_admin_with_hash_if_empty(username, &hash_password(password)?, hub_public_url)
    }

    pub fn init_admin_with_hash_if_empty(
        &self,
        username: &str,
        password_hash: &str,
        hub_public_url: &str,
    ) -> Result<Option<OwnerRecord>> {
        let id = Uuid::new_v4().to_string();
        let created_at = now_iso();
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let existing: i64 = tx.query_row("SELECT COUNT(*) FROM owner", [], |r| r.get(0))?;
        if existing > 0 {
            return Ok(None);
        }
        tx.execute(
            "INSERT INTO owner (id, username, password_hash, created_at, last_login_at)
             VALUES (?1, ?2, ?3, ?4, NULL)",
            params![id, username, password_hash, created_at],
        )?;
        tx.execute(
            "UPDATE hub_settings SET hub_public_url = ?1 WHERE id = 1",
            params![hub_public_url],
        )?;
        tx.commit()?;
        Ok(Some(OwnerRecord {
            id,
            username: username.to_string(),
        }))
    }

    pub fn get_owner_for_login(&self, username: &str) -> Result<Option<(OwnerRecord, String)>> {
        let conn = self.conn.lock().unwrap();
        conn.query_row(
            "SELECT id, username, password_hash
             FROM owner WHERE username = ?1",
            params![username],
            |r| Ok((row_to_owner(r)?, r.get(2)?)),
        )
        .optional()
        .map_err(Into::into)
    }

    pub fn get_owner_password_hash(&self, owner_id: &str) -> Result<Option<String>> {
        let conn = self.conn.lock().unwrap();
        conn.query_row(
            "SELECT password_hash FROM owner WHERE id = ?1",
            params![owner_id],
            |r| r.get(0),
        )
        .optional()
        .map_err(Into::into)
    }

    // The CLI can reset a password in a separate process. Recheck the exact hash
    // that Argon2 verified inside the SQLite write transaction that grants the session.
    pub fn login_verified(&self, owner_id: &str, verified_hash: &str) -> Result<Option<String>> {
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        if tx.execute(
            "UPDATE owner SET last_login_at = ?1 WHERE id = ?2 AND password_hash = ?3",
            params![now_iso(), owner_id, verified_hash],
        )? != 1
        {
            return Ok(None);
        }
        let token = Self::insert_session(&tx, owner_id)?;
        tx.commit()?;
        Ok(Some(token))
    }

    pub fn change_password_verified(
        &self,
        owner_id: &str,
        session_token: &str,
        verified_hash: &str,
        new_hash: &str,
    ) -> Result<Option<String>> {
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        if tx.execute(
            "UPDATE owner SET password_hash = ?1 WHERE id = ?2 AND password_hash = ?3
             AND EXISTS (SELECT 1 FROM sessions WHERE owner_id = ?2 AND token_hash = ?4 AND expires_at > ?5)",
            params![new_hash, owner_id, verified_hash, sha256_hex(session_token), now_iso()],
        )? != 1 {
            return Ok(None);
        }
        tx.execute("DELETE FROM sessions", [])?;
        let token = Self::insert_session(&tx, owner_id)?;
        tx.commit()?;
        Ok(Some(token))
    }

    #[cfg(test)]
    /// Updates the owner's pre-hashed password and atomically revokes all active sessions.
    pub fn set_owner_password_hash(&self, owner_id: &str, password_hash: &str) -> Result<()> {
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let updated = tx.execute(
            "UPDATE owner SET password_hash = ?1 WHERE id = ?2",
            params![password_hash, owner_id],
        )?;
        if updated == 0 {
            return Err(anyhow!("Owner account not found."));
        }
        tx.execute("DELETE FROM sessions", [])?;
        tx.commit()?;
        Ok(())
    }

    #[cfg(test)]
    pub fn set_owner_password(&self, owner_id: &str, password: &str) -> Result<()> {
        let password_hash = hash_password(password)?;
        self.set_owner_password_hash(owner_id, &password_hash)
    }

    /// CLI password reset: resets the single owner account and invalidates all active sessions.
    pub fn reset_owner_password(&self, password: &str) -> Result<String> {
        let password_hash = hash_password(password)?;
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let target: Option<(String, String)> = tx
            .query_row(
                "SELECT id, username FROM owner ORDER BY created_at ASC LIMIT 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let Some((owner_id, resolved_name)) = target else {
            return Err(anyhow!(
                "No owner account found. Run `berth-hub init` or complete Web Console setup first."
            ));
        };
        tx.execute(
            "UPDATE owner SET password_hash = ?1 WHERE id = ?2",
            params![password_hash, owner_id],
        )?;
        tx.execute("DELETE FROM sessions", [])?;
        tx.commit()?;
        Ok(resolved_name)
    }

    fn insert_session(conn: &Connection, owner_id: &str) -> Result<String> {
        let plaintext = random_token(TokenKind::Session);
        let hash = sha256_hex(&plaintext);
        let now = Utc::now();
        let created_at = now.format("%Y-%m-%dT%H:%M:%SZ").to_string();
        let expires_at = (now + Duration::days(7))
            .format("%Y-%m-%dT%H:%M:%SZ")
            .to_string();

        conn.execute(
            "DELETE FROM sessions WHERE expires_at <= ?1",
            params![created_at],
        )?;
        conn.execute(
            "INSERT INTO sessions (token_hash, owner_id, expires_at, created_at) VALUES (?1, ?2, ?3, ?4)",
            params![hash, owner_id, expires_at, created_at],
        )?;
        Ok(plaintext)
    }

    pub fn authenticate_session(&self, plaintext: &str) -> Result<Option<OwnerRecord>> {
        let hash = sha256_hex(plaintext);
        let now = now_iso();
        let conn = self.conn.lock().unwrap();
        conn.query_row(
            "SELECT o.id, o.username
             FROM sessions s
             JOIN owner o ON o.id = s.owner_id
             WHERE s.token_hash = ?1 AND s.expires_at > ?2",
            params![hash, now],
            row_to_owner,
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

    pub fn delete_all_sessions(&self) -> Result<usize> {
        let conn = self.conn.lock().unwrap();
        let n = conn.execute("DELETE FROM sessions", [])?;
        Ok(n)
    }

    // -- Guardrailed Agent Keys -----------------------------------------------

    #[allow(clippy::too_many_arguments)]
    pub fn create_agent_key(
        &self,
        name: &str,
        access: AccessLevel,
        shared_apps: &[String],
        allowed_nodes: &[String],
        guardrails: &AgentGuardrails,
        expires_in_days: Option<u64>,
    ) -> Result<(AgentKeyView, String)> {
        let id = Uuid::new_v4().to_string();
        let plaintext = random_token(TokenKind::Harness);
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
                id, name, prefix, token_hash, token_enc, access, shared_apps_json,
                allowed_nodes_json, guardrails_json, expires_at, revoked, created_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, 0, ?11)",
            params![
                id,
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
    ) -> Result<Option<(AgentKeyRecord, String)>> {
        let hash = sha256_hex(plaintext);
        let now_dt = Utc::now();
        let now = now_dt.format("%Y-%m-%dT%H:%M:%SZ").to_string();
        let conn = self.conn.lock().unwrap();
        let found: Option<(AgentKeyRecord, Option<String>)> = conn
            .query_row(
                "SELECT id, name, token_hash, access,
                        shared_apps_json, allowed_nodes_json, guardrails_json,
                        expires_at, revoked, last_used_at
                 FROM agent_keys
                 WHERE token_hash = ?1",
                params![hash],
                |r| Ok((row_to_agent_key(r)?, r.get(9)?)),
            )
            .optional()?;

        let Some((agent, last_used_at)) = found else {
            return Ok(None);
        };
        if agent.revoked {
            return Ok(None);
        }
        if let Some(ref exp) = agent.expires_at {
            if exp <= &now {
                return Ok(None);
            }
        }

        let owner_username: String = conn.query_row(
            "SELECT username FROM owner ORDER BY created_at ASC LIMIT 1",
            [],
            |r| r.get(0),
        )?;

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

        Ok(Some((agent, owner_username)))
    }

    /// Loads a fresh active (non-revoked, non-expired) AgentKeyRecord matching BOTH `id` and `token_hash`,
    /// so token rotation or revocation immediately invalidates active SSE streams and in-flight deploys.
    pub fn get_active_agent_key_for_token(
        &self,
        id: &str,
        token_hash: &str,
    ) -> Result<Option<(AgentKeyRecord, String)>> {
        let now = now_iso();
        let conn = self.conn.lock().unwrap();
        let rec: Option<AgentKeyRecord> = conn
            .query_row(
                "SELECT id, name, token_hash, access,
                        shared_apps_json, allowed_nodes_json, guardrails_json,
                        expires_at, revoked
                 FROM agent_keys
                 WHERE id = ?1 AND token_hash = ?2",
                params![id, token_hash],
                row_to_agent_key,
            )
            .optional()?;
        let Some(agent) = rec else {
            return Ok(None);
        };
        if agent.revoked {
            return Ok(None);
        }
        if let Some(ref exp) = agent.expires_at {
            if exp <= &now {
                return Ok(None);
            }
        }
        let owner_username: String = conn.query_row(
            "SELECT username FROM owner ORDER BY created_at ASC LIMIT 1",
            [],
            |r| r.get(0),
        )?;
        Ok(Some((agent, owner_username)))
    }

    /// Loads an AgentKeyRecord by ID without filtering on revocation or expiry, so guardrails on
    /// apps owned by a revoked or expired key remain enforced against collaborating agents.
    pub fn get_agent_key_by_id(&self, id: &str) -> Result<Option<AgentKeyRecord>> {
        let conn = self.conn.lock().unwrap();
        conn.query_row(
            "SELECT id, name, token_hash, access,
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

    pub fn list_agent_keys(&self) -> Result<Vec<AgentKeyView>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT k.id, k.name, k.prefix, k.access,
                    k.shared_apps_json, k.allowed_nodes_json, k.guardrails_json,
                    k.expires_at, k.last_used_at, k.revoked, k.created_at,
                    COUNT(a.id) AS app_count,
                    COALESCE(SUM(a.memory_mb), 0) AS alloc_mem
             FROM agent_keys k
             LEFT JOIN apps a ON a.agent_key_id = k.id
             WHERE k.revoked = 0
             GROUP BY k.id
             ORDER BY k.created_at DESC, k.name ASC, k.id ASC",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(AgentKeyView {
                id: r.get(0)?,
                name: r.get(1)?,
                prefix: r.get(2)?,
                access: enum_column(r, 3)?,
                shared_apps: json_column(r, 4)?,
                allowed_nodes: json_column(r, 5)?,
                guardrails: json_column(r, 6)?,
                expires_at: r.get(7)?,
                last_used_at: r.get(8)?,
                revoked: r.get::<_, i64>(9)? != 0,
                created_at: r.get(10)?,
                app_count: r.get(11)?,
                allocated_memory_mb: r.get(12)?,
            })
        })?;
        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(Into::into)
    }

    pub fn revoke_agent_key(&self, id: &str) -> Result<bool> {
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let owned_apps: i64 = tx.query_row(
            "SELECT COUNT(*) FROM apps WHERE agent_key_id = ?1",
            params![id],
            |r| r.get(0),
        )?;
        let n = if owned_apps == 0 {
            tx.execute("DELETE FROM agent_keys WHERE id = ?1", params![id])?
        } else {
            tx.execute(
                "UPDATE agent_keys SET revoked = 1, token_enc = '' WHERE id = ?1",
                params![id],
            )?
        };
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
        let plaintext = random_token(TokenKind::Harness);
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

    /// Computes total allocated memory (MB) across all apps accessible to an agent key
    /// (both apps owned by `agent_key_id` and apps explicitly listed in `shared_apps`), optionally
    /// excluding `exclude_app_id`. Prevents sequential memory escalation across shared apps.
    pub fn accessible_memory_usage(
        &self,
        agent_key_id: &str,
        shared_apps: &[String],
        exclude_app_id: Option<&str>,
    ) -> Result<u32> {
        let shared_set: HashSet<&str> = shared_apps.iter().map(String::as_str).collect();
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare("SELECT id, name, agent_key_id, memory_mb FROM apps")?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, Option<String>>(2)?,
                r.get::<_, i64>(3)?,
            ))
        })?;
        let mut total_mem = 0u32;
        for row in rows {
            let (id, name, owner_id, mem_mb) = row?;
            if exclude_app_id == Some(id.as_str()) {
                continue;
            }
            if owner_id.as_deref() == Some(agent_key_id) || shared_set.contains(name.as_str()) {
                total_mem = total_mem.saturating_add(mem_mb.max(0) as u32);
            }
        }
        Ok(total_mem)
    }

    // -- Servers (berth-node instances) ---------------------------------------

    #[cfg(test)]
    pub fn create_node(
        &self,
        name: &str,
        region: &str,
    ) -> std::result::Result<(NodeRecord, String), StoreMutationError> {
        self.create_node_with_policy(name, region, None, None, false, false)
    }

    pub fn create_node_with_policy(
        &self,
        name: &str,
        region: &str,
        allowed_images: Option<&[String]>,
        max_image_size_mb: Option<u64>,
        colocated: bool,
        require_gvisor: bool,
    ) -> std::result::Result<(NodeRecord, String), StoreMutationError> {
        let id = Uuid::new_v4().to_string();
        let join_token = random_token(TokenKind::Join);
        let token_hash = sha256_hex(&join_token);
        let token_enc = self
            .master_key
            .encrypt(&join_token)
            .map_err(StoreMutationError::Internal)?;
        let created_at = now_iso();

        let allowed_json = match allowed_images {
            Some(list) => serde_json::to_string(list),
            None => serde_json::to_string(DEFAULT_ALLOWED_IMAGES),
        }
        .map_err(|e| StoreMutationError::Internal(anyhow!(e)))?;
        let max_size_mb = max_image_size_mb.unwrap_or(2048) as i64;
        let colocated_i = if colocated { 1 } else { 0 };
        let require_gvisor_i = if require_gvisor { 1 } else { 0 };
        {
            let conn = self.conn.lock().unwrap();
            conn.execute(
                "INSERT INTO nodes (id, name, region, join_token_hash, join_token_enc, allowed_images_json, max_image_size_mb, colocated, require_gvisor, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                params![id, name, region, token_hash, token_enc, allowed_json, max_size_mb, colocated_i, require_gvisor_i, created_at],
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

    pub fn node_join_token(&self, node_id: &str) -> Result<Option<Option<String>>> {
        let conn = self.conn.lock().unwrap();
        let stored: Option<(String, Option<String>)> = conn
            .query_row(
                "SELECT join_token_enc, enrolled_at FROM nodes WHERE id = ?1",
                params![node_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        drop(conn);
        match stored {
            None => Ok(None),
            Some((_, Some(_))) => Ok(Some(None)),
            Some((enc, None)) if enc.is_empty() => Ok(Some(None)),
            Some((enc, None)) => Ok(Some(Some(self.master_key.decrypt(&enc)?))),
        }
    }

    pub fn rotate_node_join_token(
        &self,
        node_id: &str,
    ) -> std::result::Result<Option<(NodeRecord, String)>, StoreMutationError> {
        let join_token = random_token(TokenKind::Join);
        let token_hash = sha256_hex(&join_token);
        let token_enc = self
            .master_key
            .encrypt(&join_token)
            .map_err(StoreMutationError::Internal)?;
        {
            let conn = self.conn.lock().unwrap();
            let enrolled_at: Option<Option<String>> = conn
                .query_row(
                    "SELECT enrolled_at FROM nodes WHERE id = ?1",
                    params![node_id],
                    |r| r.get(0),
                )
                .optional()
                .map_err(|e| StoreMutationError::Internal(anyhow!(e)))?;
            match enrolled_at {
                None => return Ok(None),
                Some(Some(_)) => {
                    return Err(StoreMutationError::Conflict(
                        "Server is already enrolled; its one-time join token has been invalidated."
                            .into(),
                    ));
                }
                Some(None) => {}
            }
            let updated = conn
                .execute(
                    "UPDATE nodes SET join_token_hash = ?1, join_token_enc = ?2
                     WHERE id = ?3 AND enrolled_at IS NULL",
                    params![token_hash, token_enc, node_id],
                )
                .map_err(|e| StoreMutationError::Internal(anyhow!(e)))?;
            if updated == 0 {
                return Err(StoreMutationError::Conflict(
                    "Server is already enrolled; its one-time join token has been invalidated."
                        .into(),
                ));
            }
        }
        let node = self.get_node_by_id(node_id)?.ok_or_else(|| {
            StoreMutationError::Internal(anyhow!("Server missing after join token rotation"))
        })?;
        Ok(Some((node, join_token)))
    }

    /// Atomically exchanges a one-time join token for a persistent machine-bound node credential.
    /// The join token hash and ciphertext are permanently erased in the same statement so any
    /// second attempt (or concurrent race) with the same join token is rejected.
    pub fn enroll_node_with_join_token(
        &self,
        join_token: &str,
    ) -> Result<Option<(NodeRecord, String)>> {
        let join_hash = sha256_hex(join_token);
        let node_token = random_token(TokenKind::Node);
        let auth_hash = sha256_hex(&node_token);
        let enrolled_at = now_iso();
        let node_id: Option<String> = {
            let conn = self.conn.lock().unwrap();
            let id: Option<String> = conn
                .query_row(
                    "SELECT id FROM nodes WHERE join_token_hash = ?1 AND enrolled_at IS NULL",
                    params![join_hash],
                    |r| r.get(0),
                )
                .optional()?;
            let Some(id) = id else {
                return Ok(None);
            };
            let updated = conn.execute(
                "UPDATE nodes
                 SET join_token_hash = NULL,
                     join_token_enc = '',
                     auth_token_hash = ?1,
                     enrolled_at = ?2
                 WHERE id = ?3 AND join_token_hash = ?4 AND enrolled_at IS NULL",
                params![auth_hash, enrolled_at, id, join_hash],
            )?;
            if updated == 0 {
                return Ok(None);
            }
            Some(id)
        };
        let Some(id) = node_id else {
            return Ok(None);
        };
        let node = self
            .get_node_by_id(&id)?
            .ok_or_else(|| anyhow!("Server missing after enrollment"))?;
        Ok(Some((node, node_token)))
    }

    pub fn authenticate_node_token(&self, node_token: &str) -> Result<Option<NodeRecord>> {
        let hash = sha256_hex(node_token);
        let conn = self.conn.lock().unwrap();
        conn.query_row(
            "SELECT id, name, region, configured_runtime,
                    gvisor_available, runtime_enforced_sandbox, hub_drained, host_drained,
                    os, arch, docker_version,
                    total_memory_mb, used_memory_mb, cpu_cores, used_cpu_percent,
                    allowed_images_json, max_image_size_mb, colocated, require_gvisor,
                    enrolled_at, last_seen_at, created_at
             FROM nodes WHERE auth_token_hash = ?1 AND enrolled_at IS NOT NULL",
            params![hash],
            row_to_node,
        )
        .optional()
        .map_err(Into::into)
    }

    /// Verifies that `node_id` still exists, is enrolled, and its current `auth_token_hash`
    /// matches `token_hash` using constant-time byte comparison.
    pub fn verify_node_token_hash(&self, node_id: &str, token_hash: &str) -> Result<bool> {
        let conn = self.conn.lock().unwrap();
        let stored: Option<Option<String>> = conn
            .query_row(
                "SELECT auth_token_hash FROM nodes WHERE id = ?1 AND enrolled_at IS NOT NULL",
                params![node_id],
                |r| r.get(0),
            )
            .optional()?;
        Ok(match stored.flatten() {
            Some(current_hash) => constant_time_eq(current_hash.as_bytes(), token_hash.as_bytes()),
            None => false,
        })
    }

    /// Updates a node's runtime capabilities and heartbeat timestamp.
    /// Mutates ONLY `host_drained` (from immutable node `--drain`); never touches `hub_drained`,
    /// so stale in-flight heartbeats can never revert a Hub pause or resume, and restarting
    /// `berth-node` without `--drain` cleanly clears `host_drained`.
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
                        gvisor_available, runtime_enforced_sandbox, hub_drained, host_drained,
                        os, arch, docker_version,
                        total_memory_mb, used_memory_mb, cpu_cores, used_cpu_percent,
                        allowed_images_json, max_image_size_mb, colocated, require_gvisor,
                        enrolled_at, last_seen_at, created_at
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
                    || p.host_drained != caps.host_drained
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
        let used_cpu_percent = if caps.used_cpu_percent.is_finite() {
            caps.used_cpu_percent.max(0.0)
        } else {
            0.0
        };
        conn.execute(
            "UPDATE nodes SET
                configured_runtime = ?1,
                gvisor_available = ?2,
                runtime_enforced_sandbox = ?3,
                host_drained = ?4,
                os = ?5,
                arch = ?6,
                docker_version = ?7,
                total_memory_mb = ?8,
                used_memory_mb = ?9,
                cpu_cores = ?10,
                used_cpu_percent = ?11,
                allowed_images_json = ?12,
                max_image_size_mb = ?13,
                last_seen_at = ?14
             WHERE id = ?15",
            params![
                caps.configured_runtime,
                if caps.gvisor_available { 1 } else { 0 },
                if caps.runtime_enforced_sandbox { 1 } else { 0 },
                if caps.host_drained { 1 } else { 0 },
                os,
                arch,
                caps.docker_version,
                caps.total_memory_mb as i64,
                caps.used_memory_mb as i64,
                caps.cpu_cores as i64,
                used_cpu_percent,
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
                    gvisor_available, runtime_enforced_sandbox, hub_drained, host_drained,
                    os, arch, docker_version,
                    total_memory_mb, used_memory_mb, cpu_cores, used_cpu_percent,
                    allowed_images_json, max_image_size_mb, colocated, require_gvisor,
                    enrolled_at, last_seen_at, created_at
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
                    gvisor_available, runtime_enforced_sandbox, hub_drained, host_drained,
                    os, arch, docker_version,
                    total_memory_mb, used_memory_mb, cpu_cores, used_cpu_percent,
                    allowed_images_json, max_image_size_mb, colocated, require_gvisor,
                    enrolled_at, last_seen_at, created_at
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
                    n.runtime_enforced_sandbox, n.hub_drained, n.host_drained,
                    n.os, n.arch, n.docker_version, n.total_memory_mb,
                    n.used_memory_mb, n.cpu_cores, n.used_cpu_percent,
                    n.allowed_images_json, n.max_image_size_mb,
                    n.colocated, n.require_gvisor,
                    n.enrolled_at, n.last_seen_at, n.created_at,
                    COUNT(a.id) AS app_count
             FROM nodes n
             LEFT JOIN apps a ON a.node_id = n.id
             GROUP BY n.id
             ORDER BY n.name ASC",
        )?;
        let rows = stmt.query_map([], |r| {
            let rec = row_to_node(r)?;
            let count = r.get(22)?;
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
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        for app_id in app_ids {
            tx.execute(
                "DELETE FROM pending_volume_purges WHERE node_id = ?1 AND app_id = ?2",
                params![node_id, app_id],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    pub fn set_node_hub_drained(&self, node_id: &str, hub_drained: bool) -> Result<bool> {
        let conn = self.conn.lock().unwrap();
        let updated = conn.execute(
            "UPDATE nodes SET hub_drained = ?1 WHERE id = ?2",
            params![if hub_drained { 1 } else { 0 }, node_id],
        )?;
        Ok(updated > 0)
    }

    pub fn list_all_app_ids(&self) -> Result<Vec<String>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare("SELECT id FROM apps")?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(Into::into)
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
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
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
            let rows_data: Vec<(String, String)> = {
                let mut stmt = tx.prepare("SELECT id, allowed_nodes_json FROM agent_keys")?;
                let rows =
                    stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
                rows.collect::<std::result::Result<Vec<_>, _>>()?
            };
            for (row_id, raw) in rows_data {
                let mut allowed: Vec<String> = serde_json::from_str(&raw)?;
                let mut changed = false;
                for entry in &mut allowed {
                    if !entry.eq_ignore_ascii_case(NO_ALLOWED_NODES_SENTINEL) && entry == &old_name
                    {
                        *entry = name.to_string();
                        changed = true;
                    }
                }
                if changed {
                    tx.execute(
                        "UPDATE agent_keys SET allowed_nodes_json = ?1 WHERE id = ?2",
                        params![serde_json::to_string(&allowed)?, row_id],
                    )?;
                }
            }
        }
        tx.commit()?;
        Ok(())
    }

    // -- Gateway & Route Allocations ------------------------------------------

    pub fn gateway_settings(&self) -> Result<GatewaySettings> {
        let conn = self.conn.lock().unwrap();
        let (domain_pattern, scheme, port, hub_public_url): (String, String, u16, String) = conn
            .query_row(
                "SELECT domain_pattern, gateway_public_scheme, gateway_public_port, hub_public_url
                 FROM hub_settings WHERE id = 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )?;

        let domain_pattern = if domain_pattern.trim().is_empty() {
            String::new()
        } else {
            validate_domain_pattern(&domain_pattern)?
        };
        Ok(GatewaySettings {
            domain_pattern,
            public_scheme: scheme,
            public_port: port,
            hub_public_url: hub_public_url.trim().trim_end_matches('/').to_string(),
        })
    }

    pub fn update_gateway_settings(
        &self,
        domain_pattern: &str,
        public_scheme: &str,
        public_port: u16,
        hub_public_url: &str,
    ) -> std::result::Result<(), StoreMutationError> {
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "UPDATE hub_settings
             SET domain_pattern = ?1,
                 gateway_public_scheme = ?2,
                 gateway_public_port = ?3,
                 hub_public_url = ?4,
                 updated_at = ?5
             WHERE id = 1",
            params![
                domain_pattern,
                public_scheme,
                public_port as i64,
                hub_public_url,
                now_iso()
            ],
        )?;
        rewrite_app_domains(&tx, domain_pattern)?;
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
             WHERE r.domain != ''",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                GatewayTarget {
                    node_id: r.get(1)?,
                    app_name: r.get(2)?,
                    container_port: r.get(3)?,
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

    pub fn list_app_route_records(&self, app_id: &str) -> Result<Vec<AppRouteDbRecord>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT id, app_id, domain, container_port, created_at
             FROM app_routes
             WHERE app_id = ?1
             ORDER BY created_at ASC, rowid ASC",
        )?;
        let rows = stmt.query_map(params![app_id], |r| {
            Ok(AppRouteDbRecord {
                id: r.get(0)?,
                app_id: r.get(1)?,
                domain: r.get(2)?,
                container_port: r.get(3)?,
                created_at: r.get(4)?,
            })
        })?;
        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(Into::into)
    }

    pub fn list_routes(&self, app_id: Option<&str>) -> Result<Vec<AppRouteView>> {
        let conn = self.conn.lock().unwrap();
        list_routes_on(&conn, app_id)
    }

    #[cfg(test)]
    pub fn create_route(&self, rec: &AppRouteDbRecord) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO app_routes (id, app_id, domain, container_port, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                rec.id,
                rec.app_id,
                rec.domain,
                rec.container_port as i64,
                rec.created_at,
            ],
        )?;
        Ok(())
    }

    #[cfg(test)]
    pub fn replace_app_routes(&self, app_id: &str, routes: &[AppRouteDbRecord]) -> Result<()> {
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute("DELETE FROM app_routes WHERE app_id = ?1", params![app_id])?;
        for rec in routes {
            tx.execute(
                "INSERT INTO app_routes (id, app_id, domain, container_port, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![
                    rec.id,
                    rec.app_id,
                    rec.domain,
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
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        upsert_app_on(&tx, rec)?;
        tx.execute("DELETE FROM app_routes WHERE app_id = ?1", params![rec.id])?;
        for route in routes {
            tx.execute(
                "INSERT INTO app_routes (id, app_id, domain, container_port, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![
                    route.id,
                    route.app_id,
                    route.domain,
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
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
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

    pub fn domain_in_use_by_other(&self, domain: &str, exclude_app_id: &str) -> Result<bool> {
        let conn = self.conn.lock().unwrap();
        let found: Option<i64> = conn
            .query_row(
                "SELECT 1 FROM app_routes WHERE domain = ?1 AND app_id <> ?2",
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
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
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

        // Prune the deleted server name from every AgentKey allowlist so recreating a
        // server with the same name never resurrects access and multi-server allowlists remain valid.
        // Never collapse a previously restricted allowlist to `[]` (which means "all servers");
        // replace with the fail-closed sentinel `["(none)"]`.
        let rows_data: Vec<(String, String)> = {
            let mut stmt = tx.prepare("SELECT id, allowed_nodes_json FROM agent_keys")?;
            let rows =
                stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
            rows.collect::<std::result::Result<Vec<_>, _>>()?
        };
        for (row_id, raw) in rows_data {
            let allowed: Vec<String> = serde_json::from_str(&raw)?;
            if allowed.is_empty() || !allowed.iter().any(|n| n == &deleted_name) {
                continue;
            }
            let mut pruned: Vec<String> =
                allowed.into_iter().filter(|n| n != &deleted_name).collect();
            if pruned.is_empty() {
                pruned.push(NO_ALLOWED_NODES_SENTINEL.to_string());
            }
            tx.execute(
                "UPDATE agent_keys SET allowed_nodes_json = ?1 WHERE id = ?2",
                params![serde_json::to_string(&pruned)?, row_id],
            )?;
        }

        tx.commit()?;
        Ok(())
    }

    // -- Apps & Releases ------------------------------------------------------

    pub fn get_app_by_name(&self, name: &str) -> Result<Option<AppDbRecord>> {
        let conn = self.conn.lock().unwrap();
        conn.query_row(
            "SELECT id, name, agent_key_id, deployed_by, node_id,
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

    pub fn list_apps(&self) -> Result<Vec<AppView>> {
        let conn = self.conn.lock().unwrap();
        let mut out = {
            let mut stmt = conn.prepare(
                "SELECT a.id, a.name, a.agent_key_id, a.deployed_by,
                        a.node_id, n.name, a.status, a.active_release, a.previous_release, a.port,
                        a.health_mode, a.health_path, a.health_timeout, a.memory_mb, a.cpus,
                        a.pids_limit, a.readonly_rootfs, a.egress_disabled, a.persistent_data,
                        a.created_at, a.updated_at
                 FROM apps a
                 JOIN nodes n ON n.id = a.node_id
                 ORDER BY a.updated_at DESC, a.name ASC",
            )?;
            let rows = stmt.query_map([], row_to_app_view)?;
            rows.collect::<std::result::Result<Vec<_>, _>>()?
        };

        let all_routes = list_routes_on(&conn, None)?;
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
            "SELECT id, name, agent_key_id, deployed_by, node_id,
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
        let conn = self.conn.lock().unwrap();
        let Some(mut app) = conn
            .query_row(
                "SELECT a.id, a.name, a.agent_key_id, a.deployed_by,
                        a.node_id, n.name, a.status, a.active_release, a.previous_release, a.port,
                        a.health_mode, a.health_path, a.health_timeout, a.memory_mb, a.cpus,
                        a.pids_limit, a.readonly_rootfs, a.egress_disabled, a.persistent_data,
                        a.created_at, a.updated_at
                 FROM apps a
                 JOIN nodes n ON n.id = a.node_id
                 WHERE a.name = ?1",
                params![name],
                row_to_app_view,
            )
            .optional()?
        else {
            return Ok(None);
        };
        let routes = list_routes_on(&conn, Some(&app.id))?;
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
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let row: Option<(String, String, Option<String>)> = tx
            .query_row(
                "SELECT name, node_id, agent_key_id FROM apps WHERE id = ?1",
                params![app_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        let Some((app_name, node_id, owner_key_id)) = row else {
            return Ok(Vec::new());
        };
        tx.execute("DELETE FROM apps WHERE id = ?1", params![app_id])?;
        if let Some(key_id) = owner_key_id {
            let remaining: i64 = tx.query_row(
                "SELECT COUNT(*) FROM apps WHERE agent_key_id = ?1",
                params![key_id],
                |r| r.get(0),
            )?;
            if remaining == 0 {
                tx.execute(
                    "DELETE FROM agent_keys WHERE id = ?1 AND revoked = 1",
                    params![key_id],
                )?;
            }
        }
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
            let mut shared: Vec<String> = serde_json::from_str(&raw)?;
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

    pub fn routes_for_node(&self, node_id: &str) -> Result<Vec<RouteEntry>> {
        let conn = self.conn.lock().unwrap();
        let mut route_ports: HashMap<String, u16> = HashMap::new();
        {
            let mut rstmt = conn.prepare(
                "SELECT r.app_id, r.container_port
                 FROM app_routes r
                 JOIN apps a ON a.id = r.app_id
                 WHERE a.node_id = ?1 AND a.status = 'running'",
            )?;
            let rrows = rstmt.query_map(params![node_id], |r| {
                Ok((r.get::<_, String>(0)?, r.get(1)?))
            })?;
            for item in rrows {
                let (aid, cport) = item?;
                if cport > 0 {
                    route_ports.insert(aid, cport);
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
            let allowed_ports = route_ports.remove(&app_id).into_iter().collect();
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
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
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
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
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
                duration_ms: r.get(7)?,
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
                    duration_ms: r.get(7)?,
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
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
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
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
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
        let Ok(conn) = self.conn.lock() else {
            tracing::error!(
                action,
                "Cannot record audit event because storage is unavailable"
            );
            return;
        };
        if let Err(error) = conn.execute(
            "INSERT INTO audit_logs (actor, action, target, detail, remote_ip, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![actor, action, target, detail, remote_ip, now_iso()],
        ) {
            tracing::error!(action, %error, "Failed to record audit event");
        }
    }

    pub fn list_audit_logs_page(
        &self,
        limit: u32,
        before_id: Option<i64>,
        category: Option<&str>,
        query: Option<&str>,
    ) -> Result<AuditLogPage> {
        let page_size = limit.clamp(1, 200) as usize;
        let cat_clause = match category.map(str::trim).unwrap_or("") {
            "deploy" => "action IN ('app.deploy', 'app.rollback', 'image.push')",
            "apps" => "action IN ('app.start', 'app.stop', 'app.restart', 'app.remove', 'app.env_set', 'app.env_unset', 'app.env_restart')",
            "agents" => "action LIKE 'agent.%'",
            "servers" => "(action LIKE 'server.%' OR action = 'gateway.update')",
            "security" => "action LIKE 'auth.%'",
            _ => "1=1",
        };
        let q_trimmed = query.map(str::trim).unwrap_or("");
        let escaped_like = if q_trimmed.is_empty() {
            String::new()
        } else {
            let escaped = q_trimmed
                .replace('\\', "\\\\")
                .replace('%', "\\%")
                .replace('_', "\\_");
            format!("%{escaped}%")
        };
        let conn = self.conn.lock().unwrap();
        let total: i64 = conn.query_row(
            &format!(
                "SELECT COUNT(*) FROM audit_logs
                 WHERE {cat_clause}
                   AND (?1 = '' OR actor LIKE ?1 ESCAPE '\\' OR action LIKE ?1 ESCAPE '\\'
                        OR target LIKE ?1 ESCAPE '\\' OR detail LIKE ?1 ESCAPE '\\'
                        OR remote_ip LIKE ?1 ESCAPE '\\')"
            ),
            params![escaped_like],
            |r| r.get(0),
        )?;

        let sql = format!(
            "SELECT id, actor, action, target, detail, remote_ip, created_at
             FROM audit_logs
             WHERE {cat_clause}
               AND (?1 = '' OR actor LIKE ?1 ESCAPE '\\' OR action LIKE ?1 ESCAPE '\\'
                    OR target LIKE ?1 ESCAPE '\\' OR detail LIKE ?1 ESCAPE '\\'
                    OR remote_ip LIKE ?1 ESCAPE '\\')
               AND (?2 IS NULL OR id < ?2)
             ORDER BY id DESC
             LIMIT ?3"
        );
        let mut stmt = conn.prepare(&sql)?;
        let mut items: Vec<AuditLogView> = stmt
            .query_map(
                params![escaped_like, before_id, (page_size + 1) as i64],
                |r| {
                    Ok(AuditLogView {
                        id: r.get(0)?,
                        actor: r.get(1)?,
                        action: r.get(2)?,
                        target: r.get(3)?,
                        detail: r.get(4)?,
                        remote_ip: r.get(5)?,
                        created_at: r.get(6)?,
                    })
                },
            )?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        let has_more = items.len() > page_size;
        if has_more {
            items.truncate(page_size);
        }
        let next_before_id = if has_more {
            items.last().map(|r| r.id)
        } else {
            None
        };
        Ok(AuditLogPage {
            items,
            has_more,
            next_before_id,
            total: total.max(0) as u64,
        })
    }

    #[cfg(test)]
    pub fn list_audit_logs(&self, limit: u32) -> Result<Vec<AuditLogView>> {
        Ok(self.list_audit_logs_page(limit, None, None, None)?.items)
    }

    // -- Content-Addressed Local Image Store ----------------------------------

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
            "SELECT digest, kind, size_bytes, diff_id, uncompressed_size, created_at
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
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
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
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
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
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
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

    pub fn upsert_image_manifest_and_owner(
        &self,
        rec: &ImageManifestRecord,
        owner_key_id: &str,
    ) -> Result<()> {
        let now = now_iso();
        let layers_json = serde_json::to_string(&rec.layers)?;
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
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
                    created_at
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
                    m.created_at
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

    /// Checks whether a principal is authorized to deploy a Hub-stored `berth://` manifest
    /// onto `target_app_name`.
    /// - Direct ownership in `image_manifest_owners` (`key:<aid>`) allows deploying the key's
    ///   own uploaded image to any app it can deploy.
    /// - Release-history fallback requires the referenced app's server to be permitted by
    ///   `is_node_allowed`, and restricts `shared_apps` matches strictly to `app_name == target_app_name`
    ///   so sharing an app allows redeploying that shared app without letting a key clone another
    ///   principal's private local image into unrelated apps.
    pub fn principal_can_use_manifest<F>(
        &self,
        manifest_digest: &str,
        is_owner_session: bool,
        agent_key_id: Option<&str>,
        target_app_name: &str,
        shared_apps: &[String],
        is_node_allowed: F,
    ) -> Result<bool>
    where
        F: Fn(&str) -> bool,
    {
        if is_owner_session {
            return Ok(true);
        }
        let Some(aid) = agent_key_id else {
            return Ok(false);
        };
        let conn = self.conn.lock().unwrap();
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
        let suffix = format!("@{manifest_digest}");
        let mut stmt = conn.prepare(
            "SELECT DISTINCT a.agent_key_id, a.name, n.name
             FROM releases r
             JOIN apps a ON a.id = r.app_id
             JOIN nodes n ON n.id = a.node_id
             WHERE r.image LIKE 'berth://%' AND substr(r.image, -length(?1)) = ?1",
        )?;
        let rows = stmt.query_map(params![suffix], |r| {
            Ok((
                r.get::<_, Option<String>>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
            ))
        })?;
        for row in rows {
            let (app_key_id, app_name, node_name) = row?;
            if !is_node_allowed(&node_name) {
                continue;
            }
            let owned_match = app_key_id.as_deref() == Some(aid);
            let shared_target_match =
                app_name == target_app_name && shared_apps.iter().any(|s| s == &app_name);
            if owned_match || shared_target_match {
                return Ok(true);
            }
        }
        Ok(false)
    }

    pub fn touch_image_manifest_and_blobs(&self, manifest_digest: &str) -> Result<()> {
        let now = now_iso();
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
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
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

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
                        WHEN EXISTS (
                            SELECT 1
                            FROM image_manifest_blobs mb
                            JOIN releases r
                              ON r.image LIKE 'berth://%'
                             AND substr(r.image, -length('@' || mb.manifest_digest)) = '@' || mb.manifest_digest
                            JOIN apps a
                              ON a.id = r.app_id
                             AND (a.active_release = r.id OR a.previous_release = r.id)
                            WHERE mb.blob_digest = b.digest
                        ) THEN 3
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
            enrolled: node.enrolled_at.is_some(),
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
            used_memory_mb: if online { node.used_memory_mb } else { 0 },
            cpu_cores: node.cpu_cores,
            used_cpu_percent: if online { node.used_cpu_percent } else { 0.0 },
            allowed_images: node.allowed_images.clone(),
            max_image_size_mb: node.max_image_size_mb,
            colocated: node.colocated,
            require_gvisor: node.require_gvisor,
            app_count,
            last_seen_at: node.last_seen_at.clone(),
            created_at: node.created_at.clone(),
        }
    }
}

fn upsert_app_on(conn: &Connection, rec: &AppDbRecord) -> Result<()> {
    conn.execute(
        "INSERT INTO apps (
            id, name, agent_key_id, deployed_by, node_id, status, active_release, previous_release,
            port, health_mode, health_path, health_timeout, memory_mb, cpus,
            pids_limit, readonly_rootfs, egress_disabled, persistent_data, upstream_ip,
            created_at, updated_at
         ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20,?21)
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

fn list_routes_on(conn: &Connection, app_id: Option<&str>) -> Result<Vec<AppRouteView>> {
    let sql = if app_id.is_some() {
        "SELECT r.id, r.app_id, a.name, a.node_id, n.name, a.status,
                r.domain, r.container_port, r.created_at,
                COALESCE((SELECT gateway_public_scheme FROM hub_settings WHERE id = 1), 'https'),
                COALESCE((SELECT gateway_public_port FROM hub_settings WHERE id = 1), 0)
         FROM app_routes r
         JOIN apps a ON a.id = r.app_id
         JOIN nodes n ON n.id = a.node_id
         WHERE r.app_id = ?1
         ORDER BY r.created_at ASC, r.rowid ASC"
    } else {
        "SELECT r.id, r.app_id, a.name, a.node_id, n.name, a.status,
                r.domain, r.container_port, r.created_at,
                COALESCE((SELECT gateway_public_scheme FROM hub_settings WHERE id = 1), 'https'),
                COALESCE((SELECT gateway_public_port FROM hub_settings WHERE id = 1), 0)
         FROM app_routes r
         JOIN apps a ON a.id = r.app_id
         JOIN nodes n ON n.id = a.node_id
         ORDER BY a.name ASC, r.created_at ASC, r.rowid ASC"
    };
    let mut stmt = conn.prepare(sql)?;
    let map_row = |r: &rusqlite::Row<'_>| -> rusqlite::Result<AppRouteView> {
        let domain: String = r.get(6)?;
        let container_port = r.get(7)?;
        let scheme: String = r.get(9)?;
        let gateway_port = r.get(10)?;
        let public_url = if domain.is_empty() {
            String::new()
        } else {
            format_public_url(&scheme, &domain, gateway_port)
        };
        Ok(AppRouteView {
            id: r.get(0)?,
            app_id: r.get(1)?,
            app_name: r.get(2)?,
            node_id: r.get(3)?,
            node_name: r.get(4)?,
            app_status: r.get(5)?,
            domain,
            container_port,
            public_url,
            created_at: r.get(8)?,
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

fn row_to_owner(r: &rusqlite::Row<'_>) -> rusqlite::Result<OwnerRecord> {
    Ok(OwnerRecord {
        id: r.get(0)?,
        username: r.get(1)?,
    })
}

fn row_to_agent_key(r: &rusqlite::Row<'_>) -> rusqlite::Result<AgentKeyRecord> {
    Ok(AgentKeyRecord {
        id: r.get(0)?,
        name: r.get(1)?,
        token_hash: r.get(2)?,
        access: enum_column(r, 3)?,
        shared_apps: json_column(r, 4)?,
        allowed_nodes: json_column(r, 5)?,
        guardrails: json_column(r, 6)?,
        expires_at: r.get(7)?,
        revoked: r.get::<_, i64>(8)? != 0,
    })
}

fn row_to_node(r: &rusqlite::Row<'_>) -> rusqlite::Result<NodeRecord> {
    let hub_drained = r.get::<_, i64>(6)? != 0;
    let host_drained = r.get::<_, i64>(7)? != 0;
    let used_cpu_raw: f64 = r.get(14)?;
    Ok(NodeRecord {
        id: r.get(0)?,
        name: r.get(1)?,
        region: r.get(2)?,
        configured_runtime: r.get(3)?,
        gvisor_available: r.get::<_, i64>(4)? != 0,
        runtime_enforced_sandbox: r.get::<_, i64>(5)? != 0,
        hub_drained,
        host_drained,
        accepting_deploys: !hub_drained && !host_drained,
        os: r.get(8)?,
        arch: r.get(9)?,
        docker_version: r.get(10)?,
        total_memory_mb: r.get(11)?,
        used_memory_mb: r.get(12)?,
        cpu_cores: r.get(13)?,
        used_cpu_percent: if used_cpu_raw.is_finite() {
            used_cpu_raw.max(0.0)
        } else {
            0.0
        },
        allowed_images: json_column(r, 15)?,
        max_image_size_mb: r.get(16)?,
        colocated: r.get::<_, i64>(17)? != 0,
        require_gvisor: r.get::<_, i64>(18)? != 0,
        enrolled_at: r.get(19)?,
        last_seen_at: r.get(20)?,
        created_at: r.get(21)?,
    })
}

fn row_to_image_blob(r: &rusqlite::Row<'_>) -> rusqlite::Result<ImageBlobRecord> {
    Ok(ImageBlobRecord {
        digest: r.get(0)?,
        kind: enum_column(r, 1)?,
        size_bytes: r.get(2)?,
        diff_id: r.get(3)?,
        uncompressed_size: r.get(4)?,
        created_at: r.get(5)?,
    })
}

fn row_to_image_manifest(r: &rusqlite::Row<'_>) -> rusqlite::Result<ImageManifestRecord> {
    Ok(ImageManifestRecord {
        digest: r.get(0)?,
        name: r.get(1)?,
        config_digest: r.get(2)?,
        config_size: r.get(3)?,
        os: r.get(4)?,
        arch: r.get(5)?,
        compressed_size_bytes: r.get(6)?,
        uncompressed_size_bytes: r.get(7)?,
        layers: json_column(r, 8)?,
        created_at: r.get(9)?,
    })
}

fn row_to_app(r: &rusqlite::Row<'_>) -> rusqlite::Result<AppDbRecord> {
    Ok(AppDbRecord {
        id: r.get(0)?,
        name: r.get(1)?,
        agent_key_id: r.get(2)?,
        deployed_by: r.get(3)?,
        node_id: r.get(4)?,
        status: r.get(5)?,
        active_release: r.get(6)?,
        previous_release: r.get(7)?,
        port: r.get(8)?,
        health_mode: enum_column(r, 9)?,
        health_path: r.get(10)?,
        health_timeout: r.get(11)?,
        memory_mb: r.get(12)?,
        cpus: r.get(13)?,
        pids_limit: r.get(14)?,
        readonly_rootfs: r.get::<_, i64>(15)? != 0,
        egress_disabled: r.get::<_, i64>(16)? != 0,
        persistent_data: r.get::<_, i64>(17)? != 0,
        upstream_ip: r.get(18)?,
        created_at: r.get(19)?,
        updated_at: r.get(20)?,
    })
}

fn row_to_app_view(r: &rusqlite::Row<'_>) -> rusqlite::Result<AppView> {
    Ok(AppView {
        id: r.get(0)?,
        name: r.get(1)?,
        agent_key_id: r.get(2)?,
        deployed_by: r.get(3)?,
        node_id: r.get(4)?,
        node_name: r.get(5)?,
        public_url: String::new(),
        status: r.get(6)?,
        active_release: r.get(7)?,
        previous_release: r.get(8)?,
        port: r.get(9)?,
        health_mode: enum_column(r, 10)?,
        health_path: r.get(11)?,
        health_timeout: r.get(12)?,
        memory_mb: r.get(13)?,
        cpus: r.get(14)?,
        pids_limit: r.get(15)?,
        readonly_rootfs: r.get::<_, i64>(16)? != 0,
        egress_disabled: r.get::<_, i64>(17)? != 0,
        persistent_data: r.get::<_, i64>(18)? != 0,
        routes: Vec::new(),
        live_state: String::new(),
        live_cpu_percent: 0.0,
        live_memory_mb: 0.0,
        created_at: r.get(19)?,
        updated_at: r.get(20)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_app(id: &str, name: &str, node_id: &str, port: u16, now: &str) -> AppDbRecord {
        AppDbRecord {
            id: id.into(),
            name: name.into(),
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
    fn audit_retention_is_enforced_on_each_insert() {
        let store = Store::open_in_memory(MasterKey::from_bytes([7; 32])).unwrap();
        let db = store.conn.lock().unwrap();
        db.execute_batch(
            "WITH RECURSIVE n(x) AS (VALUES (1) UNION ALL SELECT x+1 FROM n WHERE x<10001)
             INSERT INTO audit_logs (actor, action, target, detail, remote_ip, created_at)
             SELECT 'owner', 'test', '', '', '', '' FROM n;",
        )
        .unwrap();
        let bounds: (i64, i64) = db
            .query_row("SELECT count(*), min(id) FROM audit_logs", [], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .unwrap();
        assert_eq!(bounds, (10_000, 2));
    }

    #[test]
    fn malformed_stored_policies_fail_closed() {
        let store = Store::open_in_memory(MasterKey::from_bytes([7; 32])).unwrap();
        store.ensure_test_admin();
        let (node, _) = store.create_node("limited", "test").unwrap();
        let (agent, token) = store
            .create_agent_key(
                "codex",
                AccessLevel::Full,
                &[],
                std::slice::from_ref(&node.name),
                &AgentGuardrails::default(),
                None,
            )
            .unwrap();
        let hash = sha256_hex(&token);
        for column in [
            "allowed_nodes_json",
            "guardrails_json",
            "shared_apps_json",
            "access",
        ] {
            let conn = store.conn.lock().unwrap();
            let stmt = format!("UPDATE agent_keys SET {column} = 'invalid' WHERE id = ?1");
            conn.execute_batch("SAVEPOINT corrupt").unwrap();
            conn.execute(&stmt, params![agent.id]).unwrap();
            drop(conn);
            assert!(store.authenticate_agent_key(&token).is_err(), "{column}");
            assert!(store
                .get_active_agent_key_for_token(&agent.id, &hash)
                .is_err());
            assert!(store.list_agent_keys().is_err());
            store
                .conn
                .lock()
                .unwrap()
                .execute_batch("ROLLBACK TO corrupt; RELEASE corrupt")
                .unwrap();
        }
        store
            .conn
            .lock()
            .unwrap()
            .execute("UPDATE nodes SET allowed_images_json = 'invalid'", [])
            .unwrap();
        assert!(store.get_node_by_id(&node.id).is_err());
    }

    #[test]
    fn agent_key_can_be_revealed_and_rotated() {
        let store = Store::open_in_memory(MasterKey::from_bytes([9u8; 32])).unwrap();
        let _owner = store.ensure_test_admin();
        let (view, token) = store
            .create_agent_key(
                "test-agent",
                AccessLevel::Read,
                &[],
                &[],
                &AgentGuardrails::default(),
                Some(30),
            )
            .unwrap();
        assert!(view.expires_at.is_some());

        assert_eq!(
            store.agent_key_token(&view.id).unwrap().as_deref(),
            Some(token.as_str())
        );
        let (orig_rec, orig_owner_name) = store.authenticate_agent_key(&token).unwrap().unwrap();
        assert_eq!(orig_owner_name, "admin");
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

        // Key with 0 owned apps is physically deleted on revoke.
        store.revoke_agent_key(&view.id).unwrap();
        assert!(store.agent_key_token(&view.id).unwrap().is_none());
        assert!(store
            .get_active_agent_key_for_token(&view.id, &rot_rec.token_hash)
            .unwrap()
            .is_none());
        assert!(store.get_agent_key_by_id(&view.id).unwrap().is_none());
        assert!(store
            .list_agent_keys()
            .unwrap()
            .iter()
            .all(|k| k.id != view.id));

        // Key with an owned app keeps a hidden guardrail tombstone (scrubbed token_enc, omitted
        // from list_agent_keys) until its last owned app is deleted.
        let (node, _) = store.create_node("node-rev-gc", "sg").unwrap();
        let (owned_key, _) = store
            .create_agent_key(
                "owned-key",
                AccessLevel::Full,
                &[],
                &[],
                &AgentGuardrails::default(),
                Some(30),
            )
            .unwrap();
        let now = now_iso();
        let mut owned_app = sample_app("app-rev-gc", "rev-gc-app", &node.id, 8080, &now);
        owned_app.agent_key_id = Some(owned_key.id.clone());
        store.upsert_app(&owned_app).unwrap();
        store.revoke_agent_key(&owned_key.id).unwrap();
        assert!(store
            .list_agent_keys()
            .unwrap()
            .iter()
            .all(|k| k.id != owned_key.id));
        assert!(
            store
                .get_agent_key_by_id(&owned_key.id)
                .unwrap()
                .unwrap()
                .revoked
        );
        store.delete_app(&owned_app.id, false).unwrap();
        assert!(store.get_agent_key_by_id(&owned_key.id).unwrap().is_none());
    }

    #[test]
    fn renaming_server_updates_key_scopes_and_rejects_duplicate_names() {
        let store = Store::open_in_memory(MasterKey::from_bytes([11u8; 32])).unwrap();
        let _owner = store.ensure_test_admin();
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

        let (agent, _) = store
            .create_agent_key(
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
            .list_agent_keys()
            .unwrap()
            .into_iter()
            .find(|a| a.id == agent.id)
            .unwrap();
        assert_eq!(updated.allowed_nodes, vec!["node-new".to_string()]);
        let renamed = store.get_node_by_id(&node.id).unwrap().unwrap();
        assert_eq!(renamed.name, "node-new");
    }

    #[test]
    fn gateway_settings_rewrite_flexible_domain_templates_and_workers_have_empty_allowed_ports() {
        let store = Store::open_in_memory(MasterKey::from_bytes([23u8; 32])).unwrap();
        let _owner = store.ensure_test_admin();
        let defaults = store.gateway_settings().unwrap();
        assert!(defaults.domain_pattern.is_empty());
        assert_eq!(defaults.public_scheme, "https");
        assert_eq!(defaults.public_port, 0);
        let pat1 = validate_domain_pattern("apps.example.test").unwrap();
        assert_eq!(pat1, "{app}.apps.example.test");
        store
            .update_gateway_settings(&pat1, "https", 0, "https://berth.example.test")
            .unwrap();
        let gw1 = store.gateway_settings().unwrap();
        assert_eq!(gw1.public_scheme, "https");
        assert_eq!(gw1.public_port, 0);
        assert_eq!(gw1.hub_public_url, "https://berth.example.test");

        let (node, _) = store.create_node("home-node", "home").unwrap();
        let now = now_iso();
        store
            .upsert_app(&sample_app("app-web", "demo", &node.id, 8080, &now))
            .unwrap();
        store
            .upsert_app(&sample_app("app-worker", "worker", &node.id, 8080, &now))
            .unwrap();
        store
            .replace_app_routes(
                "app-web",
                &[AppRouteDbRecord {
                    id: "r1".into(),
                    app_id: "app-web".into(),
                    domain: "demo.apps.example.test".into(),
                    container_port: 8080,
                    created_at: now,
                }],
            )
            .unwrap();

        // Switch to single-level suffix pattern `{app}-app.new.test`!
        let pat2 = validate_domain_pattern("{app}-app.new.test").unwrap();
        store
            .update_gateway_settings(&pat2, "http", 8082, "")
            .unwrap();

        let node_routes = store.routes_for_node(&node.id).unwrap();
        let demo = node_routes.iter().find(|r| r.app_name == "demo").unwrap();
        assert_eq!(demo.allowed_ports, vec![8080]);
        let worker = node_routes.iter().find(|r| r.app_name == "worker").unwrap();
        assert!(worker.allowed_ports.is_empty());

        let targets = store.list_domain_targets().unwrap();
        assert!(targets.contains_key("demo-app.new.test"));

        let view = store.get_app_view("demo").unwrap().unwrap();
        assert_eq!(view.routes.len(), 1);
        assert_eq!(view.public_url, "http://demo-app.new.test:8082");
    }

    #[test]
    fn deleting_app_cleans_shared_apps_queues_volume_purge_and_ownership_is_immutable() {
        let store = Store::open_in_memory(MasterKey::from_bytes([24u8; 32])).unwrap();
        let _owner = store.ensure_test_admin();
        let (node, _) = store.create_node("node-share", "lab").unwrap();
        let (agent, _) = store
            .create_agent_key(
                "reader",
                AccessLevel::Read,
                &["demo".to_string()],
                &["node-share".to_string()],
                &AgentGuardrails::default(),
                None,
            )
            .unwrap();
        let now = now_iso();
        let mut owner_app = sample_app("app-share", "demo", &node.id, 8080, &now);
        store.upsert_app(&owner_app).unwrap();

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
            .list_agent_keys()
            .unwrap()
            .into_iter()
            .find(|key| key.id == agent.id)
            .unwrap();
        assert!(reader.shared_apps.is_empty());
    }

    #[test]
    fn atomic_owner_init_logout_all_and_cursor_audit_pagination() {
        let store = Store::open_in_memory(MasterKey::from_bytes([33u8; 32])).unwrap();
        assert!(!store.has_owner().unwrap());
        let owner = store
            .init_admin_if_empty("admin", "first-password-123", "https://berth.example.test")
            .unwrap()
            .unwrap();
        assert!(store.has_owner().unwrap());
        assert!(store
            .init_admin_if_empty(
                "admin2",
                "second-password-456",
                "https://berth.example.test"
            )
            .unwrap()
            .is_none());

        let verified_hash = store.get_owner_password_hash(&owner.id).unwrap().unwrap();
        let s1 = store
            .login_verified(&owner.id, &verified_hash)
            .unwrap()
            .unwrap();
        let s2 = store
            .login_verified(&owner.id, &verified_hash)
            .unwrap()
            .unwrap();
        assert_eq!(
            store.authenticate_session(&s1).unwrap().unwrap().id,
            owner.id
        );
        assert_eq!(store.delete_all_sessions().unwrap(), 2);
        assert!(store.authenticate_session(&s1).unwrap().is_none());
        assert!(store.authenticate_session(&s2).unwrap().is_none());

        let s3 = store
            .login_verified(&owner.id, &verified_hash)
            .unwrap()
            .unwrap();
        store
            .set_owner_password(&owner.id, "reset-password-789")
            .unwrap();
        assert!(store.authenticate_session(&s3).unwrap().is_none());
        assert!(store
            .login_verified(&owner.id, &verified_hash)
            .unwrap()
            .is_none());
        let current = store.get_owner_password_hash(&owner.id).unwrap().unwrap();
        assert!(store
            .change_password_verified(&owner.id, &s3, &current, &verified_hash)
            .unwrap()
            .is_none());
        let fresh = store.login_verified(&owner.id, &current).unwrap().unwrap();
        assert!(store
            .change_password_verified(&owner.id, &fresh, &verified_hash, &verified_hash)
            .unwrap()
            .is_none());
        assert!(store.authenticate_session(&fresh).unwrap().is_some());

        // Cursor pagination + category + search filtering
        for i in 1..=5 {
            store.record_audit("admin", "app.deploy", &format!("app-{i}"), "ok", "1.2.3.4");
        }
        store.record_audit("admin", "auth.login", "console", "session", "1.2.3.4");

        let p1 = store
            .list_audit_logs_page(2, None, Some("deploy"), None)
            .unwrap();
        assert_eq!(p1.total, 5);
        assert_eq!(p1.items.len(), 2);
        assert!(p1.has_more);
        assert_eq!(p1.items[0].target, "app-5");
        assert_eq!(p1.items[1].target, "app-4");

        let p2 = store
            .list_audit_logs_page(2, p1.next_before_id, Some("deploy"), None)
            .unwrap();
        assert_eq!(p2.items.len(), 2);
        assert!(p2.has_more);
        assert_eq!(p2.items[0].target, "app-3");
        assert_eq!(p2.items[1].target, "app-2");

        let p3 = store
            .list_audit_logs_page(2, p2.next_before_id, Some("deploy"), None)
            .unwrap();
        assert_eq!(p3.items.len(), 1);
        assert!(!p3.has_more);
        assert!(p3.next_before_id.is_none());
        assert_eq!(p3.items[0].target, "app-1");

        let q = store
            .list_audit_logs_page(10, None, None, Some("app-3"))
            .unwrap();
        assert_eq!(q.total, 1);
        assert_eq!(q.items[0].target, "app-3");
    }

    #[test]
    fn update_node_meta_never_rewrites_reserved_none_sentinel() {
        let store = Store::open_in_memory(MasterKey::from_bytes([130u8; 32])).unwrap();
        let _owner = store.ensure_test_admin();
        let (corrupt_node, _) = store.create_node(NO_ALLOWED_NODES_SENTINEL, "sg").unwrap();
        let (key, _) = store
            .create_agent_key(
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
                .get_agent_key_by_id(&key.id)
                .unwrap()
                .unwrap()
                .allowed_nodes,
            vec![NO_ALLOWED_NODES_SENTINEL.to_string()]
        );
    }

    #[test]
    fn evict_lru_image_blobs_respects_all_four_priority_tiers() {
        let store = Store::open_in_memory(MasterKey::from_bytes([131u8; 32])).unwrap();
        let _owner = store.ensure_test_admin();
        let (node, _) = store.create_node("node-lru", "sg").unwrap();
        let (agent, _) = store
            .create_agent_key(
                "ci-bot",
                AccessLevel::Full,
                &[],
                &[],
                &AgentGuardrails::default(),
                None,
            )
            .unwrap();
        let owner_scope = format!("key:{}", agent.id);
        let mk_digest = |ch: char| format!("sha256:{}", ch.to_string().repeat(64));

        // 4 blobs of 100 bytes each (total = 400 bytes), ordered so that higher-priority-to-keep
        // blobs actually have OLDER timestamps — proving tier order beats raw LRU timestamps!
        let d_active = mk_digest('1');
        let d_prev = mk_digest('2');
        let d_stale = mk_digest('3');
        let d_uncommitted = mk_digest('4');
        let d_orphan = mk_digest('5');

        let mk_blob = |digest: &str, ts: &str| ImageBlobRecord {
            digest: digest.to_string(),
            kind: BlobKind::Config,
            size_bytes: 100,
            diff_id: None,
            uncompressed_size: 100,
            created_at: ts.to_string(),
        };

        // Insert active, previous, stale, uncommitted, and orphan blobs (500 bytes total).
        store
            .upsert_image_blob_and_owner(&mk_blob(&d_active, "2026-01-01T00:00:00Z"), &owner_scope)
            .unwrap();
        store
            .upsert_image_blob_and_owner(&mk_blob(&d_prev, "2026-01-02T00:00:00Z"), &owner_scope)
            .unwrap();
        store
            .upsert_image_blob_and_owner(&mk_blob(&d_stale, "2026-01-03T00:00:00Z"), &owner_scope)
            .unwrap();
        store
            .upsert_image_blob_and_owner(
                &mk_blob(&d_uncommitted, "2026-01-04T00:00:00Z"),
                &owner_scope,
            )
            .unwrap();
        store
            .upsert_image_blob_and_owner(&mk_blob(&d_orphan, "2026-01-05T00:00:00Z"), &owner_scope)
            .unwrap();

        let mk_manifest = |m_digest: &str, cfg_digest: &str, name: &str| ImageManifestRecord {
            digest: m_digest.to_string(),
            name: name.to_string(),
            config_digest: cfg_digest.to_string(),
            config_size: 100,
            os: "linux".into(),
            arch: "amd64".into(),
            compressed_size_bytes: 100,
            uncompressed_size_bytes: 100,
            layers: Vec::new(),
            created_at: "2026-01-01T00:00:00Z".into(),
        };
        let m_active = mk_digest('a');
        let m_prev = mk_digest('b');
        let m_stale = mk_digest('c');
        store
            .upsert_image_manifest_and_owner(
                &mk_manifest(&m_active, &d_active, "app"),
                &owner_scope,
            )
            .unwrap();
        store
            .upsert_image_manifest_and_owner(&mk_manifest(&m_prev, &d_prev, "app"), &owner_scope)
            .unwrap();
        store
            .upsert_image_manifest_and_owner(&mk_manifest(&m_stale, &d_stale, "app"), &owner_scope)
            .unwrap();

        // Force deterministic last_accessed_at so active/prev are OLDEST while orphan is NEWEST,
        // and strip owners from `d_orphan` to make it tier 0.
        {
            let conn = store.conn.lock().unwrap();
            conn.execute(
                "UPDATE image_blobs SET last_accessed_at = '2026-01-01T00:00:00Z' WHERE digest = ?1",
                params![d_active],
            )
            .unwrap();
            conn.execute(
                "UPDATE image_blobs SET last_accessed_at = '2026-01-02T00:00:00Z' WHERE digest = ?1",
                params![d_prev],
            )
            .unwrap();
            conn.execute(
                "UPDATE image_blobs SET last_accessed_at = '2026-01-03T00:00:00Z' WHERE digest = ?1",
                params![d_stale],
            )
            .unwrap();
            conn.execute(
                "UPDATE image_blobs SET last_accessed_at = '2026-01-04T00:00:00Z' WHERE digest = ?1",
                params![d_uncommitted],
            )
            .unwrap();
            conn.execute(
                "UPDATE image_blobs SET last_accessed_at = '2026-01-05T00:00:00Z' WHERE digest = ?1",
                params![d_orphan],
            )
            .unwrap();
            conn.execute(
                "DELETE FROM image_blob_owners WHERE digest = ?1",
                params![d_orphan],
            )
            .unwrap();
        }

        // Attach `m_active` as active_release and `m_prev` as previous_release of an app.
        let now = now_iso();
        let mut app = sample_app("app-lru", "lru-demo", &node.id, 8080, &now);
        app.active_release = Some("rel-active".into());
        app.previous_release = Some("rel-prev".into());
        store.upsert_app(&app).unwrap();
        store
            .record_release(&ReleaseView {
                id: "rel-prev".into(),
                app_id: app.id.clone(),
                kind: "app.deploy".into(),
                image: format!("berth://app@{m_prev}"),
                image_tag: "berth/lru-demo:rel-prev".into(),
                status: "superseded".into(),
                image_cached: true,
                duration_ms: 100,
                deploy_log: String::new(),
                created_at: "2026-01-02T00:00:00Z".into(),
            })
            .unwrap();
        store
            .record_release(&ReleaseView {
                id: "rel-active".into(),
                app_id: app.id.clone(),
                kind: "app.deploy".into(),
                image: format!("berth://app@{m_active}"),
                image_tag: "berth/lru-demo:rel-active".into(),
                status: "active".into(),
                image_cached: true,
                duration_ms: 100,
                deploy_log: String::new(),
                created_at: "2026-01-03T00:00:00Z".into(),
            })
            .unwrap();

        let empty_pins = HashSet::new();
        // Evict down to 200 bytes (3 of 5 blobs): MUST evict tier 0 (orphan), tier 1 (uncommitted),
        // then tier 2 (stale committed) — keeping BOTH tier 3 blobs (active + previous) despite their
        // older last_accessed_at timestamps!
        let (evicted, remaining) = store.evict_lru_image_blobs(200, &empty_pins, 0).unwrap();
        assert_eq!(remaining, 200);
        assert_eq!(
            evicted,
            vec![d_orphan.clone(), d_uncommitted.clone(), d_stale.clone()]
        );
        assert!(store.get_image_blob(&d_active).unwrap().is_some());
        assert!(store.get_image_blob(&d_prev).unwrap().is_some());

        // Evicting further down to 100 bytes evicts oldest tier-3 blob (`d_active`) while keeping `d_prev`.
        let (evicted2, remaining2) = store.evict_lru_image_blobs(100, &empty_pins, 0).unwrap();
        assert_eq!(remaining2, 100);
        assert_eq!(evicted2, vec![d_active]);
        assert!(store.get_image_blob(&d_prev).unwrap().is_some());
    }

    #[test]
    fn app_routes_enforces_unique_single_route_per_app() {
        let store = Store::open_in_memory(MasterKey::from_bytes([132u8; 32])).unwrap();
        let _owner = store.ensure_test_admin();
        let (node, _) = store.create_node("node-uniq", "sg").unwrap();
        let now = now_iso();
        store
            .upsert_app(&sample_app("app-u1", "uniq-demo", &node.id, 8080, &now))
            .unwrap();
        store
            .create_route(&AppRouteDbRecord {
                id: "r-1".into(),
                app_id: "app-u1".into(),
                domain: "uniq-demo.apps.example.test".into(),
                container_port: 8080,
                created_at: now.clone(),
            })
            .unwrap();
        let second = store.create_route(&AppRouteDbRecord {
            id: "r-2".into(),
            app_id: "app-u1".into(),
            domain: "uniq-demo-2.apps.example.test".into(),
            container_port: 8081,
            created_at: now,
        });
        assert!(
            second.is_err(),
            "app_routes UNIQUE(app_id) must reject a second route for the same app"
        );
    }
}
