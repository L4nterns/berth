use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

// ---------------------------------------------------------------------------
// Health, Identity, Agent Keys & Resource Guardrails
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HealthResponse {
    pub status: String,
    pub version: String,
    pub initialized: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SetupRequest {
    #[serde(default = "default_admin_username")]
    pub username: String,
    pub password: String,
}

fn default_admin_username() -> String {
    "admin".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChangePasswordRequest {
    pub current_password: String,
    pub new_password: String,
}

pub const MAX_AGENT_APPS: u32 = 500;
pub const MIN_CONTAINER_MEMORY_MB: u32 = 32;
pub const MAX_CONTAINER_MEMORY_MB: u32 = 65_536;
pub const MAX_AGENT_TOTAL_MEMORY_MB: u32 = 131_072;
pub const MIN_CONTAINER_CPUS: f64 = 0.1;
pub const MAX_CONTAINER_CPUS: f64 = 64.0;
pub const MIN_CONTAINER_PIDS: u32 = 32;
pub const MAX_CONTAINER_PIDS: u32 = 8_192;
pub const DEFAULT_OWNER_PIDS_LIMIT: u32 = 256;
pub const IMAGE_UPLOAD_CHUNK_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_IMAGE_CONFIG_BYTES: usize = 1024 * 1024;
pub const DEFAULT_IMAGE_CACHE_MB: u64 = 4096;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentGuardrails {
    /// Maximum number of apps owned/created by this key (`0` = shared-apps-only, cannot create new apps).
    pub max_apps: u32,
    pub max_memory_mb: u32,
    pub max_total_memory_mb: u32,
    pub max_cpus: f64,
    pub max_pids: u32,
    #[serde(default)]
    pub allow_public_ports: bool,
    #[serde(default)]
    pub allow_egress: bool,
    #[serde(default)]
    pub allow_persistent_data: bool,
    #[serde(default = "default_true")]
    pub require_readonly_rootfs: bool,
}

impl Default for AgentGuardrails {
    fn default() -> Self {
        Self {
            max_apps: 3,
            max_memory_mb: 256,
            max_total_memory_mb: 1024,
            max_cpus: 0.5,
            max_pids: 256,
            allow_public_ports: false,
            allow_egress: false,
            allow_persistent_data: false,
            require_readonly_rootfs: true,
        }
    }
}

impl AgentGuardrails {
    /// Admin / Owner limits are always at least as permissive as the maximum legal agent key bounds
    /// so a Hub Admin can always manage or redeploy any app on any server.
    pub fn owner_defaults() -> Self {
        Self {
            max_apps: 10_000,
            max_memory_mb: MAX_CONTAINER_MEMORY_MB,
            max_total_memory_mb: 1_048_576,
            max_cpus: MAX_CONTAINER_CPUS,
            max_pids: MAX_CONTAINER_PIDS,
            allow_public_ports: true,
            allow_egress: true,
            allow_persistent_data: true,
            require_readonly_rootfs: false,
        }
    }
}

/// Verifies that `requested` guardrails do not exceed `ceiling` on any resource limit or security flag.
pub fn validate_guardrails_within_ceiling(
    requested: &AgentGuardrails,
    ceiling: &AgentGuardrails,
) -> Result<(), String> {
    if requested.max_apps > ceiling.max_apps {
        return Err(format!(
            "Requested max_apps ({}) exceeds user ceiling ({}).",
            requested.max_apps, ceiling.max_apps
        ));
    }
    if requested.max_memory_mb > ceiling.max_memory_mb {
        return Err(format!(
            "Requested max_memory_mb ({}) exceeds user ceiling ({}).",
            requested.max_memory_mb, ceiling.max_memory_mb
        ));
    }
    if requested.max_total_memory_mb > ceiling.max_total_memory_mb {
        return Err(format!(
            "Requested max_total_memory_mb ({}) exceeds user ceiling ({}).",
            requested.max_total_memory_mb, ceiling.max_total_memory_mb
        ));
    }
    if !requested.max_cpus.is_finite()
        || !ceiling.max_cpus.is_finite()
        || requested.max_cpus > ceiling.max_cpus + 1e-9
    {
        return Err(format!(
            "Requested max_cpus ({}) exceeds user ceiling ({}).",
            requested.max_cpus, ceiling.max_cpus
        ));
    }
    if requested.max_pids > ceiling.max_pids {
        return Err(format!(
            "Requested max_pids ({}) exceeds user ceiling ({}).",
            requested.max_pids, ceiling.max_pids
        ));
    }
    if ceiling.require_readonly_rootfs && !requested.require_readonly_rootfs {
        return Err(
            "User ceiling requires read-only rootfs (require_readonly_rootfs must be true)."
                .to_string(),
        );
    }
    if !ceiling.allow_egress && requested.allow_egress {
        return Err("User ceiling does not permit outbound egress (allow_egress).".to_string());
    }
    if !ceiling.allow_persistent_data && requested.allow_persistent_data {
        return Err(
            "User ceiling does not permit persistent /data volumes (allow_persistent_data)."
                .to_string(),
        );
    }
    if !ceiling.allow_public_ports && requested.allow_public_ports {
        return Err("User ceiling does not permit public ports (allow_public_ports).".to_string());
    }
    Ok(())
}

/// Computes effective guardrails clamped to `ceiling` (ensuring live ceiling tightening takes immediate effect).
pub fn clamp_guardrails(requested: &AgentGuardrails, ceiling: &AgentGuardrails) -> AgentGuardrails {
    let max_memory_mb = requested.max_memory_mb.min(ceiling.max_memory_mb);
    let max_total_memory_mb = requested
        .max_total_memory_mb
        .min(ceiling.max_total_memory_mb)
        .max(max_memory_mb.min(ceiling.max_total_memory_mb));
    let max_cpus = if requested.max_cpus.is_finite() && ceiling.max_cpus.is_finite() {
        requested.max_cpus.min(ceiling.max_cpus)
    } else if ceiling.max_cpus.is_finite() {
        ceiling.max_cpus
    } else {
        0.5
    };
    AgentGuardrails {
        max_apps: requested.max_apps.min(ceiling.max_apps),
        max_memory_mb,
        max_total_memory_mb,
        max_cpus,
        max_pids: requested.max_pids.min(ceiling.max_pids),
        allow_public_ports: requested.allow_public_ports && ceiling.allow_public_ports,
        allow_egress: requested.allow_egress && ceiling.allow_egress,
        allow_persistent_data: requested.allow_persistent_data && ceiling.allow_persistent_data,
        require_readonly_rootfs: requested.require_readonly_rootfs
            || ceiling.require_readonly_rootfs,
    }
}

/// Verifies that a Harness Key's `allowed_nodes` does not widen beyond its owning User's `ceiling`
/// (empty `ceiling` means all nodes are allowed).
pub fn validate_allowed_nodes_within_ceiling(
    requested: &[String],
    ceiling: &[String],
) -> Result<(), String> {
    if ceiling.is_empty() {
        return Ok(());
    }
    if requested.is_empty() {
        return Err(format!(
            "Harness key cannot allow all servers; must be a subset of user's allowed servers ({}).",
            ceiling.join(", ")
        ));
    }
    for node in requested {
        if !ceiling.iter().any(|allowed| allowed == node) {
            return Err(format!(
                "Server '{node}' is outside user's allowed servers ({}).",
                ceiling.join(", ")
            ));
        }
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UserRole {
    Admin,
    #[default]
    User,
}

impl UserRole {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Admin => "admin",
            Self::User => "user",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "admin" => Some(Self::Admin),
            "user" => Some(Self::User),
            _ => None,
        }
    }

    pub fn is_admin(&self) -> bool {
        matches!(self, Self::Admin)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AccessLevel {
    #[default]
    Read,
    Full,
}

impl AccessLevel {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Full => "full",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "read" => Some(Self::Read),
            "full" => Some(Self::Full),
            _ => None,
        }
    }

    pub fn allows_write(&self) -> bool {
        matches!(self, Self::Full)
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct GatewayPublicSummary {
    pub base_domain: String,
    pub gateway_public_host: String,
    pub gateway_public_scheme: String,
    pub gateway_public_port: u16,
    pub port_pool_start: u16,
    pub port_pool_end: u16,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IdentityView {
    pub principal_type: String, // "admin" | "user" | "agent"
    pub user_id: String,
    pub username: String,
    pub role: UserRole,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_key_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_name: Option<String>,
    pub access: AccessLevel,
    pub version: String,
    #[serde(default)]
    pub allowed_nodes: Vec<String>,
    #[serde(default)]
    pub shared_apps: Vec<String>,
    #[serde(default)]
    pub guardrails: Option<AgentGuardrails>,
    pub app_count: u32,
    pub allocated_memory_mb: u32,
    #[serde(default)]
    pub gateway: GatewayPublicSummary,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserView {
    pub id: String,
    pub username: String,
    pub role: UserRole,
    pub guardrails: AgentGuardrails,
    #[serde(default)]
    pub allowed_nodes: Vec<String>,
    pub disabled: bool,
    pub app_count: usize,
    pub key_count: usize,
    pub created_at: String,
    pub last_login_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateUserRequest {
    pub username: String,
    pub password: String,
    #[serde(default)]
    pub role: UserRole,
    #[serde(default)]
    pub guardrails: Option<AgentGuardrails>,
    #[serde(default)]
    pub allowed_nodes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateUserRequest {
    #[serde(default)]
    pub guardrails: Option<AgentGuardrails>,
    #[serde(default)]
    pub allowed_nodes: Option<Vec<String>>,
    #[serde(default)]
    pub disabled: Option<bool>,
    #[serde(default)]
    pub password: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentKeyView {
    pub id: String,
    pub owner_user_id: String,
    pub owner_username: String,
    pub name: String,
    pub prefix: String,
    pub access: AccessLevel,
    #[serde(default)]
    pub shared_apps: Vec<String>,
    #[serde(default)]
    pub allowed_nodes: Vec<String>,
    pub guardrails: AgentGuardrails,
    pub app_count: u32,
    pub allocated_memory_mb: u32,
    pub expires_at: Option<String>,
    pub last_used_at: Option<String>,
    pub revoked: bool,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreatedAgentKeyResponse {
    pub agent: AgentKeyView,
    pub plaintext: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StopAgentAppsResponse {
    pub stopped: Vec<String>,
    pub failed: Vec<StopAgentAppsFailure>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StopAgentAppsFailure {
    pub app_name: String,
    pub message: String,
}

// ---------------------------------------------------------------------------
// Servers (Nodes)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ContainerMetric {
    pub app_name: String,
    pub release_id: String,
    pub state: String,
    pub cpu_percent: f64,
    pub memory_usage_mb: f64,
    pub live_ip: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeCapabilities {
    pub docker_version: String,
    pub configured_runtime: String,
    pub gvisor_available: bool,
    pub runtime_enforced_sandbox: bool,
    pub accepting_deploys: bool,
    pub os: String,
    pub arch: String,
    pub total_memory_mb: u64,
    pub used_memory_mb: u64,
    pub cpu_cores: u32,
    #[serde(default)]
    pub allowed_images: Vec<String>,
    #[serde(default)]
    pub max_image_size_mb: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeView {
    pub id: String,
    pub name: String,
    pub region: String,
    pub online: bool,
    pub tunnel_connected: bool,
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
    #[serde(default)]
    pub allowed_images: Vec<String>,
    #[serde(default)]
    pub max_image_size_mb: u64,
    pub app_count: u32,
    pub last_seen_at: Option<String>,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreatedNodeResponse {
    pub node: NodeView,
    pub join_token: String,
}

// ---------------------------------------------------------------------------
// Apps, Releases, Manifests, Env
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum HealthMode {
    #[default]
    Http,
    Tcp,
    None,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AppProtocol {
    #[default]
    Http,
    Tcp,
    Udp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RouteKind {
    #[default]
    Domain,
    Port,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppRouteSpec {
    /// Exposure kind. When omitted: HTTP defaults to Domain (if base_domain configured) or Port; TCP/UDP always use Port.
    #[serde(default)]
    pub kind: Option<RouteKind>,
    #[serde(default)]
    pub protocol: AppProtocol,
    /// Optional requested public port within Berth's port pool (0 / omitted = auto-allocate without collision).
    #[serde(default)]
    pub public_port: u16,
    /// Target port inside the container (1-65535).
    pub container_port: u16,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppRouteView {
    pub id: String,
    pub app_id: String,
    pub app_name: String,
    pub node_id: String,
    pub node_name: String,
    pub app_status: String,
    pub kind: RouteKind,
    pub protocol: AppProtocol,
    pub domain: String,
    pub public_port: u16,
    pub container_port: u16,
    pub public_url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bound: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub created_at: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AppManifest {
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default)]
    pub health_mode: Option<HealthMode>,
    #[serde(default)]
    pub health_path: Option<String>,
    #[serde(default)]
    pub health_timeout: Option<u32>,
    #[serde(default)]
    pub memory_mb: Option<u32>,
    #[serde(default)]
    pub cpus: Option<f64>,
    #[serde(default)]
    pub readonly_rootfs: Option<bool>,
    #[serde(default)]
    pub egress_disabled: Option<bool>,
    #[serde(default)]
    pub persistent_data: Option<bool>,
    #[serde(default)]
    pub routes: Option<Vec<AppRouteSpec>>,
}

/// Build the domain hostname for an app route (`{app}.{base_domain}`, or `{app}-{port}.{base_domain}` for secondary HTTP routes).
pub fn format_app_domain(base_domain: &str, app_name: &str, extra_port: Option<u16>) -> String {
    match extra_port {
        None => format!("{app_name}.{base_domain}"),
        Some(port) => format!("{app_name}-{port}.{base_domain}"),
    }
}

/// Build the URL shown to users. Non-default ports are part of the URL.
pub fn format_public_url(scheme: &str, domain: &str, port: u16) -> String {
    let default_port = if scheme == "http" { 80 } else { 443 };
    if port == 0 || port == default_port {
        format!("{scheme}://{domain}")
    } else {
        format!("{scheme}://{domain}:{port}")
    }
}

pub fn format_port_url(protocol: AppProtocol, host: &str, port: u16) -> String {
    if host.is_empty() || port == 0 {
        return String::new();
    }
    let scheme = match protocol {
        AppProtocol::Http => "http",
        AppProtocol::Tcp => "tcp",
        AppProtocol::Udp => "udp",
    };
    let formatted_host = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_string()
    };
    format!("{scheme}://{formatted_host}:{port}")
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppView {
    pub id: String,
    pub name: String,
    pub owner_user_id: String,
    pub owner_username: String,
    pub agent_key_id: Option<String>,
    pub deployed_by: String,
    pub node_id: String,
    pub node_name: String,
    pub public_url: String,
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
    #[serde(default)]
    pub routes: Vec<AppRouteView>,
    #[serde(default)]
    pub live_state: String,
    #[serde(default)]
    pub live_cpu_percent: f64,
    #[serde(default)]
    pub live_memory_mb: f64,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReleaseView {
    pub id: String,
    pub app_id: String,
    pub kind: String,
    pub image: String,
    pub image_tag: String,
    pub status: String,
    #[serde(default)]
    pub image_cached: bool,
    #[serde(default)]
    pub duration_ms: u64,
    #[serde(default)]
    pub deploy_log: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppEnvEntry {
    pub key: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnvListResponse {
    pub entries: Vec<AppEnvEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditLogView {
    pub id: i64,
    pub actor: String,
    pub action: String,
    pub target: String,
    pub detail: String,
    pub remote_ip: String,
    pub created_at: String,
}

// ---------------------------------------------------------------------------
// Network / Gateway Settings
// ---------------------------------------------------------------------------

pub const DEFAULT_PORT_POOL_START: u16 = 20000;
pub const DEFAULT_PORT_POOL_END: u16 = 29999;

fn default_port_pool_start() -> u16 {
    DEFAULT_PORT_POOL_START
}

fn default_port_pool_end() -> u16 {
    DEFAULT_PORT_POOL_END
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GatewaySettingsView {
    pub base_domain: String,
    pub gateway_public_host: String,
    pub gateway_public_scheme: String,
    pub gateway_public_port: u16,
    pub hub_listen: String,
    pub gateway_listen: String,
    pub port_pool_start: u16,
    pub port_pool_end: u16,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateGatewaySettingsRequest {
    #[serde(default)]
    pub base_domain: String,
    #[serde(default)]
    pub gateway_public_host: String,
    #[serde(default = "default_scheme")]
    pub gateway_public_scheme: String,
    #[serde(default)]
    pub gateway_public_port: u16,
    #[serde(default = "default_port_pool_start")]
    pub port_pool_start: u16,
    #[serde(default = "default_port_pool_end")]
    pub port_pool_end: u16,
}

// ---------------------------------------------------------------------------
// API Request Payloads
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoginRequest {
    #[serde(default = "default_admin_username")]
    pub username: String,
    pub password: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateAgentKeyRequest {
    pub name: String,
    pub access: AccessLevel,
    #[serde(default)]
    pub shared_apps: Vec<String>,
    #[serde(default)]
    pub allowed_nodes: Vec<String>,
    #[serde(default)]
    pub guardrails: AgentGuardrails,
    #[serde(default)]
    pub expires_in_days: Option<u64>,
}

/// Update an Agent Key's editable metadata without changing key material.
/// Expiry behavior:
/// - `clear_expiry: true` -> removes expiration (never expires)
/// - `expires_in_days: Some(n)` -> sets expiration to `n` days from now
/// - both unset -> preserves existing expiration untouched
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateAgentKeyRequest {
    pub name: String,
    pub access: AccessLevel,
    #[serde(default)]
    pub shared_apps: Vec<String>,
    #[serde(default)]
    pub allowed_nodes: Vec<String>,
    #[serde(default)]
    pub expires_in_days: Option<u64>,
    #[serde(default)]
    pub clear_expiry: bool,
    pub guardrails: AgentGuardrails,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateNodeRequest {
    pub name: String,
    #[serde(default = "default_region")]
    pub region: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateNodeRequest {
    pub name: String,
    #[serde(default = "default_region")]
    pub region: String,
}

fn default_region() -> String {
    "default".to_string()
}

fn default_scheme() -> String {
    "https".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeployRequest {
    #[serde(default)]
    pub node: Option<String>,
    /// Prebuilt OCI image reference (e.g. `ghcr.io/org/app:v1.2.3` or `traefik/whoami:v1.10`).
    pub image: String,
    #[serde(default)]
    pub manifest: AppManifest,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnvUpdateRequest {
    pub set: BTreeMap<String, String>,
    #[serde(default = "default_true")]
    pub restart: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnvUnsetRequest {
    pub keys: Vec<String>,
    #[serde(default = "default_true")]
    pub restart: bool,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RollbackRequest {
    #[serde(default)]
    pub release_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemoveAppRequest {
    #[serde(default)]
    pub purge_data: bool,
}

// ---------------------------------------------------------------------------
// Multi-Server Agent RPC Protocol (Control Plane <-> Compute Node over WSS)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TunnelProto {
    Tcp,
    Udp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct AllowedPort {
    pub protocol: TunnelProto,
    pub port: u16,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RouteEntry {
    pub app_id: String,
    pub app_name: String,
    pub release_id: String,
    pub upstream_ip: String,
    pub allowed_ports: Vec<AllowedPort>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KnownAppState {
    pub app_id: String,
    pub app_name: String,
    pub active_release_id: Option<String>,
    pub running: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContainerSpec {
    pub app_id: String,
    pub app_name: String,
    pub release_id: String,
    pub port: u16,
    pub allowed_ports: Vec<AllowedPort>,
    pub health_mode: HealthMode,
    pub health_path: String,
    pub health_timeout: u32,
    pub memory_mb: u32,
    pub cpus: f64,
    pub pids_limit: u32,
    pub readonly_rootfs: bool,
    pub egress_disabled: bool,
    pub persistent_data: bool,
    pub env: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum NodeCommand {
    Deploy {
        spec: ContainerSpec,
        image: String,
        previous_release_id: Option<String>,
        previous_image_tag: Option<String>,
        keep_releases: usize,
        known_image_tags: Vec<String>,
    },
    ActivateRelease {
        spec: ContainerSpec,
        source_image: String,
        image_tag: String,
        previous_release_id: Option<String>,
    },
    Stop {
        app_id: String,
        app_name: String,
        release_id: Option<String>,
    },
    CleanupRelease {
        app_id: String,
        app_name: String,
        release_id: String,
        image_tag: String,
    },
    Remove {
        app_id: String,
        app_name: String,
        release_ids: Vec<String>,
        image_tags: Vec<String>,
        purge_data: bool,
    },
    Logs {
        app_name: String,
        release_id: String,
        tail: u32,
        follow: bool,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum NodeCommandResult {
    Deployed {
        image_tag: String,
        container_ip: String,
        health_ms: u64,
        #[serde(default)]
        pruned_image_tags: Vec<String>,
    },
    Stopped,
    Removed,
    LogsComplete,
    ImageNotFound {
        message: String,
    },
    Error {
        message: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ControlToAgent {
    Welcome {
        node_id: String,
        routes: Vec<RouteEntry>,
        known_apps: Vec<KnownAppState>,
        #[serde(default)]
        purge_volume_app_ids: Vec<String>,
    },
    SyncRoutes {
        routes: Vec<RouteEntry>,
    },
    Execute {
        request_id: String,
        command: Box<NodeCommand>,
    },
    Cancel {
        request_id: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum AgentToControl {
    Hello {
        capabilities: NodeCapabilities,
    },
    Heartbeat {
        capabilities: NodeCapabilities,
        metrics: Vec<ContainerMetric>,
    },
    VolumesPurged {
        app_ids: Vec<String>,
    },
    LogLine {
        request_id: String,
        line: String,
    },
    Result {
        request_id: String,
        outcome: NodeCommandResult,
    },
}

/// Real-time push events streamed to connected Web Console clients over SSE (`/api/v1/events`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum LiveEvent {
    AppUpdated {
        app_name: String,
        status: String,
    },
    DeployProgress {
        app_name: String,
        release_id: String,
        stage: String,
        line: String,
    },
    NodeUpdated {
        node_name: String,
        online: bool,
    },
    GatewayUpdated,
    MetricsUpdated,
    SyncRequired,
}

// ---------------------------------------------------------------------------
// Built-in Content-Addressed Local Image Push / Node Fetch API
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BlobKind {
    Config,
    Layer,
}

impl BlobKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Config => "config",
            Self::Layer => "layer",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "config" => Some(Self::Config),
            "layer" => Some(Self::Layer),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CheckBlobsRequest {
    pub digests: Vec<String>,
    #[serde(default)]
    pub config_digest: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExistingImageManifest {
    pub image_ref: String,
    pub digest: String,
    pub name: String,
    pub os: String,
    pub arch: String,
    pub uncompressed_size_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CheckBlobsResponse {
    pub present: Vec<String>,
    pub missing: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub existing_manifest: Option<ExistingImageManifest>,
    pub max_chunk_bytes: u64,
    pub max_image_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StartBlobUploadRequest {
    pub digest: String,
    pub kind: BlobKind,
    pub total_size: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StartBlobUploadResponse {
    pub upload_id: String,
    pub offset: u64,
    pub max_chunk_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlobUploadChunkResponse {
    pub upload_id: String,
    pub offset: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompleteBlobUploadResponse {
    pub digest: String,
    pub kind: BlobKind,
    pub size_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diff_id: Option<String>,
    pub uncompressed_size: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateImageManifestRequest {
    pub name: String,
    pub config_digest: String,
    pub layers: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateImageManifestResponse {
    pub image_ref: String,
    pub digest: String,
    pub name: String,
    pub os: String,
    pub arch: String,
    pub compressed_size_bytes: u64,
    pub uncompressed_size_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeImageLayer {
    pub digest: String,
    pub diff_id: String,
    pub size_bytes: u64,
    pub uncompressed_size: u64,
    pub media_type: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeImageManifest {
    pub digest: String,
    pub name: String,
    pub config_digest: String,
    pub config_size: u64,
    pub os: String,
    pub arch: String,
    pub uncompressed_size_bytes: u64,
    pub layers: Vec<NodeImageLayer>,
}

/// NDJSON stream event emitted by the HTTP deploy endpoint to CLI / MCP / Web Console.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum StreamEvent {
    Log {
        line: String,
    },
    Done {
        app: Box<AppView>,
        release: ReleaseView,
    },
    Error {
        message: String,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn access_level_and_guardrail_defaults() {
        assert_eq!(AccessLevel::Read.as_str(), "read");
        assert_eq!(AccessLevel::Full.as_str(), "full");
        assert!(!AccessLevel::Read.allows_write());
        assert!(AccessLevel::Full.allows_write());
        assert_eq!(AccessLevel::parse("READ"), Some(AccessLevel::Read));
        assert_eq!(AccessLevel::parse(" full "), Some(AccessLevel::Full));
        assert_eq!(AccessLevel::parse("admin"), None);

        let g = AgentGuardrails::default();
        assert_eq!(g.max_apps, 3);
        assert_eq!(g.max_memory_mb, 256);
        assert_eq!(g.max_total_memory_mb, 1024);
        assert_eq!(g.max_cpus, 0.5);
        assert_eq!(g.max_pids, 256);
        assert!(!g.allow_public_ports);
        assert!(!g.allow_egress);
        assert!(!g.allow_persistent_data);
        assert!(g.require_readonly_rootfs);
        assert_eq!(DEFAULT_OWNER_PIDS_LIMIT, 256);
    }

    #[test]
    fn format_app_domain_uses_clean_subdomain_scheme() {
        assert_eq!(
            format_app_domain("apps.example.com", "my-api", None),
            "my-api.apps.example.com"
        );
        assert_eq!(
            format_app_domain("apps.example.com", "my-api", Some(3000)),
            "my-api-3000.apps.example.com"
        );
    }

    #[test]
    fn blob_kind_and_image_push_protocol_roundtrip() {
        assert_eq!(BlobKind::Config.as_str(), "config");
        assert_eq!(BlobKind::Layer.as_str(), "layer");
        assert_eq!(BlobKind::parse("CONFIG"), Some(BlobKind::Config));
        assert_eq!(BlobKind::parse(" layer "), Some(BlobKind::Layer));
        assert_eq!(BlobKind::parse("other"), None);
        assert_eq!(IMAGE_UPLOAD_CHUNK_BYTES, 16 * 1024 * 1024);
        assert_eq!(MAX_IMAGE_CONFIG_BYTES, 1024 * 1024);
        assert_eq!(DEFAULT_IMAGE_CACHE_MB, 4096);

        let start = StartBlobUploadRequest {
            digest: format!("sha256:{}", "a".repeat(64)),
            kind: BlobKind::Layer,
            total_size: 4096,
        };
        let encoded = serde_json::to_string(&start).unwrap();
        assert!(encoded.contains("\"kind\":\"layer\""));
        let decoded: StartBlobUploadRequest = serde_json::from_str(&encoded).unwrap();
        assert_eq!(decoded.kind, BlobKind::Layer);
        assert_eq!(decoded.total_size, 4096);

        let manifest = NodeImageManifest {
            digest: format!("sha256:{}", "b".repeat(64)),
            name: "my-api".into(),
            config_digest: format!("sha256:{}", "c".repeat(64)),
            config_size: 512,
            os: "linux".into(),
            arch: "amd64".into(),
            uncompressed_size_bytes: 1024 * 1024,
            layers: vec![NodeImageLayer {
                digest: format!("sha256:{}", "d".repeat(64)),
                diff_id: format!("sha256:{}", "e".repeat(64)),
                size_bytes: 2048,
                uncompressed_size: 1024 * 1024,
                media_type: "application/vnd.oci.image.layer.v1.tar+gzip".into(),
            }],
        };
        let m_json = serde_json::to_string(&manifest).unwrap();
        let m_back: NodeImageManifest = serde_json::from_str(&m_json).unwrap();
        assert_eq!(m_back.os, "linux");
        assert_eq!(m_back.arch, "amd64");
        assert_eq!(m_back.layers.len(), 1);

        let check = CheckBlobsResponse {
            present: vec![],
            missing: vec![format!("sha256:{}", "a".repeat(64))],
            existing_manifest: None,
            max_chunk_bytes: IMAGE_UPLOAD_CHUNK_BYTES as u64,
            max_image_bytes: 2 * 1024 * 1024 * 1024,
        };
        let check_json = serde_json::to_string(&check).unwrap();
        assert!(!check_json.contains("existing_manifest"));
        assert_eq!(
            serde_json::to_string(&crate::ImagePolicyTrust::LocalOnly).unwrap(),
            "\"local_only\""
        );
        assert_eq!(
            serde_json::to_string(&crate::ImagePolicyTrust::CuratedTrusted).unwrap(),
            "\"curated_trusted\""
        );
        assert_eq!(
            serde_json::to_string(&crate::ImagePolicyTrust::CustomOrWildcard).unwrap(),
            "\"custom_or_wildcard\""
        );
    }

    #[test]
    fn user_role_and_guardrail_ceiling_enforcement() {
        assert_eq!(UserRole::Admin.as_str(), "admin");
        assert_eq!(UserRole::User.as_str(), "user");
        assert!(UserRole::Admin.is_admin());
        assert!(!UserRole::User.is_admin());
        assert_eq!(UserRole::parse("ADMIN"), Some(UserRole::Admin));
        assert_eq!(UserRole::parse(" user "), Some(UserRole::User));
        assert_eq!(UserRole::parse("owner"), None);
        assert_eq!(
            serde_json::to_string(&UserRole::Admin).unwrap(),
            "\"admin\""
        );
        assert_eq!(serde_json::to_string(&UserRole::User).unwrap(), "\"user\"");

        let ceiling = AgentGuardrails {
            max_apps: 5,
            max_memory_mb: 512,
            max_total_memory_mb: 2048,
            max_cpus: 1.0,
            max_pids: 256,
            allow_public_ports: false,
            allow_egress: false,
            allow_persistent_data: false,
            require_readonly_rootfs: true,
        };

        // Equal to or stricter than ceiling passes
        assert!(validate_guardrails_within_ceiling(&ceiling, &ceiling).is_ok());
        assert!(validate_guardrails_within_ceiling(&AgentGuardrails::default(), &ceiling).is_ok());

        // Each single escalation must fail
        let cases = [
            AgentGuardrails {
                max_apps: 6,
                ..ceiling.clone()
            },
            AgentGuardrails {
                max_memory_mb: 513,
                ..ceiling.clone()
            },
            AgentGuardrails {
                max_total_memory_mb: 2049,
                ..ceiling.clone()
            },
            AgentGuardrails {
                max_cpus: 1.5,
                ..ceiling.clone()
            },
            AgentGuardrails {
                max_cpus: f64::NAN,
                ..ceiling.clone()
            },
            AgentGuardrails {
                max_pids: 257,
                ..ceiling.clone()
            },
            AgentGuardrails {
                require_readonly_rootfs: false,
                ..ceiling.clone()
            },
            AgentGuardrails {
                allow_egress: true,
                ..ceiling.clone()
            },
            AgentGuardrails {
                allow_persistent_data: true,
                ..ceiling.clone()
            },
            AgentGuardrails {
                allow_public_ports: true,
                ..ceiling.clone()
            },
        ];
        for bad in &cases {
            assert!(
                validate_guardrails_within_ceiling(bad, &ceiling).is_err(),
                "expected ceiling violation for {bad:?}"
            );
            let clamped = clamp_guardrails(bad, &ceiling);
            assert!(
                validate_guardrails_within_ceiling(&clamped, &ceiling).is_ok(),
                "clamped guardrails must satisfy ceiling: {clamped:?}"
            );
        }

        // Allowed nodes subset enforcement
        let node_ceiling = vec!["dev-1".to_string(), "dev-2".to_string()];
        assert!(validate_allowed_nodes_within_ceiling(&["dev-1".into()], &node_ceiling).is_ok());
        assert!(validate_allowed_nodes_within_ceiling(&[], &node_ceiling).is_err());
        assert!(validate_allowed_nodes_within_ceiling(&["prod-1".into()], &node_ceiling).is_err());
        assert!(validate_allowed_nodes_within_ceiling(&[], &[]).is_ok());
    }
}
