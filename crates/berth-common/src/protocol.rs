use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

// ---------------------------------------------------------------------------
// Health, Identity, Agent Keys & Resource Guardrails
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HealthResponse {
    pub status: String,
    pub version: String,
    pub initialized: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SetupRequest {
    pub username: String,
    pub password: String,
    pub hub_public_url: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChangePasswordRequest {
    pub current_password: String,
    pub new_password: String,
}

pub const MAX_AGENT_APPS: u32 = 500;
pub const MAX_AGENT_KEY_EXPIRY_DAYS: u64 = 3_650;
pub const MIN_CONTAINER_MEMORY_MB: u32 = 32;
pub const MAX_CONTAINER_MEMORY_MB: u32 = 65_536;
pub const MAX_AGENT_TOTAL_MEMORY_MB: u32 = 131_072;
pub const MIN_CONTAINER_CPUS: f64 = 0.1;
pub const MAX_CONTAINER_CPUS: f64 = 64.0;
pub const MIN_CONTAINER_PIDS: u32 = 32;
pub const MAX_AGENT_PIDS: u32 = 1_024;
pub const MAX_CONTAINER_PIDS: u32 = 8_192;
pub const DEFAULT_CONTAINER_PIDS: u32 = 256;
pub const IMAGE_UPLOAD_CHUNK_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_IMAGE_CONFIG_BYTES: usize = 1024 * 1024;
pub const MAX_IMAGE_LAYERS: usize = 128;
pub const DEFAULT_IMAGE_CACHE_MB: u64 = 4096;
pub const DEFAULT_GATEWAY_TIMEOUT_SECS: u64 = 120;
pub const MIN_GATEWAY_TIMEOUT_SECS: u64 = 10;
pub const MAX_GATEWAY_TIMEOUT_SECS: u64 = 3600;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentGuardrails {
    /// Maximum number of apps owned/created by this key (`0` = shared-apps-only, cannot create new apps).
    pub max_apps: u32,
    pub max_memory_mb: u32,
    pub max_total_memory_mb: u32,
    pub max_cpus: f64,
}

impl Default for AgentGuardrails {
    fn default() -> Self {
        Self {
            max_apps: 5,
            max_memory_mb: 512,
            max_total_memory_mb: 1536,
            max_cpus: 1.0,
        }
    }
}

impl AgentGuardrails {
    /// Owner limits are always at least as permissive as the maximum legal agent key bounds
    /// so the Hub Owner can always manage or redeploy any app on any server.
    pub fn owner_defaults() -> Self {
        Self {
            max_apps: 10_000,
            max_memory_mb: MAX_CONTAINER_MEMORY_MB,
            max_total_memory_mb: 1_048_576,
            max_cpus: MAX_CONTAINER_CPUS,
        }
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

    pub fn allows_write(&self) -> bool {
        matches!(self, Self::Full)
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GatewayPublicSummary {
    pub domain_pattern: String,
    pub wildcard_domain: String,
    pub gateway_public_scheme: String,
    pub gateway_public_port: u16,
    pub hub_public_url: String,
    pub gateway_timeout_secs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdentityView {
    pub principal_type: String, // "owner" | "agent"
    pub username: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub agent_key_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub agent_name: Option<String>,
    pub access: AccessLevel,
    pub version: String,
    pub allowed_nodes: Vec<String>,
    pub shared_apps: Vec<String>,
    pub guardrails: Option<AgentGuardrails>,
    pub app_count: u32,
    pub allocated_memory_mb: u32,
    pub gateway: GatewayPublicSummary,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentKeyView {
    pub id: String,
    pub name: String,
    pub prefix: String,
    pub access: AccessLevel,
    pub shared_apps: Vec<String>,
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
#[serde(deny_unknown_fields)]
pub struct CreatedAgentKeyResponse {
    pub agent: AgentKeyView,
    pub plaintext: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StopAgentAppsResponse {
    pub stopped: Vec<String>,
    pub failed: Vec<StopAgentAppsFailure>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StopAgentAppsFailure {
    pub app_name: String,
    pub message: String,
}

// ---------------------------------------------------------------------------
// Servers (Nodes)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContainerMetric {
    pub app_name: String,
    pub release_id: String,
    pub state: String,
    pub cpu_percent: f64,
    pub memory_usage_mb: f64,
    pub live_ip: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeCapabilities {
    pub docker_version: String,
    pub configured_runtime: String,
    pub gvisor_available: bool,
    pub runtime_enforced_sandbox: bool,
    pub accepting_deploys: bool,
    /// Immutable host-level drain lock (`berth-node --drain` / `BERTH_NODE_DRAIN=true`).
    /// Reported separately from Hub-persisted drain so heartbeats never conflate the two states.
    pub host_drained: bool,
    pub os: String,
    pub arch: String,
    pub total_memory_mb: u64,
    pub used_memory_mb: u64,
    pub cpu_cores: u32,
    pub used_cpu_percent: f64,
    pub allowed_images: Vec<String>,
    pub max_image_size_mb: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeView {
    pub id: String,
    pub name: String,
    pub region: String,
    pub enrolled: bool,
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
    pub used_cpu_percent: f64,
    pub allowed_images: Vec<String>,
    pub max_image_size_mb: u64,
    pub colocated: bool,
    pub require_gvisor: bool,
    pub app_count: u32,
    pub last_seen_at: Option<String>,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OrphanVolumeView {
    pub name: String,
    pub app_id: String,
    pub app_name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub size_bytes: Option<u64>,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PruneOrphanVolumesRequest {
    #[serde(default)]
    pub volume_names: Vec<String>,
    #[serde(default)]
    pub all: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PruneOrphanVolumesResponse {
    pub removed: Vec<String>,
    pub failed: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SetNodeDrainRequest {
    pub accepting_deploys: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreatedNodeResponse {
    pub node: NodeView,
    pub join_token: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnrollNodeResponse {
    pub node_id: String,
    pub node_name: String,
    pub node_token: String,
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

/// HTTP/WebSocket domain route specification exposed behind Hub's wildcard reverse proxy.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppRouteSpec {
    /// Target HTTP/WebSocket port inside the container (1-65535).
    pub container_port: u16,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppRouteView {
    pub id: String,
    pub app_id: String,
    pub app_name: String,
    pub node_id: String,
    pub node_name: String,
    pub app_status: String,
    pub domain: String,
    pub container_port: u16,
    pub public_url: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppManifest {
    pub port: Option<u16>,
    pub health_mode: Option<HealthMode>,
    pub health_path: Option<String>,
    pub health_timeout: Option<u32>,
    pub memory_mb: Option<u32>,
    pub cpus: Option<f64>,
    pub pids_limit: Option<u32>,
    pub readonly_rootfs: Option<bool>,
    pub egress_disabled: Option<bool>,
    pub persistent_data: Option<bool>,
    pub routes: Option<Vec<AppRouteSpec>>,
}

/// Build the domain hostname for an app from a flexible template (`{app}.apps.example.com`,
/// `app-{app}.example.com`, `{app}-app.example.com`, or shorthand `apps.example.com`).
pub fn format_app_domain(domain_pattern: &str, app_name: &str) -> String {
    if let Ok(parts) = crate::parse_domain_pattern(domain_pattern) {
        return parts.format_domain(app_name);
    }
    let clean = domain_pattern.trim().trim_matches('.');
    format!("{app_name}.{clean}")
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

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppView {
    pub id: String,
    pub name: String,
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
    pub routes: Vec<AppRouteView>,
    pub live_state: String,
    pub live_cpu_percent: f64,
    pub live_memory_mb: f64,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseView {
    pub id: String,
    pub app_id: String,
    pub kind: String,
    pub image: String,
    pub image_tag: String,
    pub status: String,
    pub image_cached: bool,
    pub duration_ms: u64,
    pub deploy_log: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppEnvEntry {
    pub key: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnvListResponse {
    pub entries: Vec<AppEnvEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditLogView {
    pub id: i64,
    pub actor: String,
    pub action: String,
    pub target: String,
    pub detail: String,
    pub remote_ip: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditLogPage {
    pub items: Vec<AuditLogView>,
    pub has_more: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_before_id: Option<i64>,
    pub total: u64,
}

// ---------------------------------------------------------------------------
// Network / Gateway Settings
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GatewaySettingsView {
    pub domain_pattern: String,
    pub wildcard_domain: String,
    pub gateway_public_scheme: String,
    pub gateway_public_port: u16,
    pub hub_public_url: String,
    pub hub_listen: String,
    pub gateway_listen: String,
    pub gateway_timeout_secs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateGatewaySettingsRequest {
    /// `None` keeps the saved app template, scheme, and port; `Some("")` clears the template;
    /// `Some(template)` parses the scheme, `{app}` domain, and optional port from one value.
    pub domain_pattern: Option<String>,
    /// `None` keeps the currently saved console URL; `Some("")` is rejected as invalid.
    pub hub_public_url: Option<String>,
}

// ---------------------------------------------------------------------------
// API Request Payloads
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoginRequest {
    pub username: String,
    pub password: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateAgentKeyRequest {
    pub name: String,
    pub access: AccessLevel,
    #[serde(default)]
    pub shared_apps: Vec<String>,
    #[serde(default)]
    pub allowed_nodes: Vec<String>,
    #[serde(default)]
    pub guardrails: AgentGuardrails,
    pub expires_in_days: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateNodeRequest {
    pub name: String,
    #[serde(default = "default_region")]
    pub region: String,
    pub allowed_images: Option<Vec<String>>,
    pub max_image_size_mb: Option<u64>,
    #[serde(default)]
    pub colocated: bool,
    #[serde(default)]
    pub require_gvisor: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateNodeRequest {
    pub name: String,
    #[serde(default = "default_region")]
    pub region: String,
}

fn default_region() -> String {
    "default".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeployRequest {
    /// Required for new apps. Omitting this on an update keeps the pinned server.
    pub node: Option<String>,
    /// Prebuilt OCI image reference (e.g. `ghcr.io/org/app:v1.2.3` or `berth://...`).
    pub image: String,
    #[serde(default)]
    pub manifest: AppManifest,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnvUpdateRequest {
    pub set: BTreeMap<String, String>,
    #[serde(default = "default_true")]
    pub restart: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnvUnsetRequest {
    pub keys: Vec<String>,
    #[serde(default = "default_true")]
    pub restart: bool,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RollbackRequest {
    pub release_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemoveAppRequest {
    #[serde(default)]
    pub purge_data: bool,
}

// ---------------------------------------------------------------------------
// Multi-Server Agent RPC Protocol (Control Plane <-> Compute Node over WSS)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RouteEntry {
    pub app_id: String,
    pub app_name: String,
    pub release_id: String,
    pub upstream_ip: String,
    pub allowed_ports: Vec<u16>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KnownAppState {
    pub app_id: String,
    pub app_name: String,
    pub active_release_id: Option<String>,
    pub running: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContainerSpec {
    pub app_id: String,
    pub app_name: String,
    pub release_id: String,
    pub port: u16,
    pub allowed_ports: Vec<u16>,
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
#[serde(deny_unknown_fields, tag = "cmd", rename_all = "snake_case")]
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
    SetAcceptingDeploys {
        accepting: bool,
    },
    ListOrphanVolumes {
        known_app_ids: Vec<String>,
    },
    PruneOrphanVolumes {
        known_app_ids: Vec<String>,
        volume_names: Vec<String>,
        all: bool,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, tag = "result", rename_all = "snake_case")]
pub enum NodeCommandResult {
    Deployed {
        image_tag: String,
        container_ip: String,
        health_ms: u64,
        pruned_image_tags: Vec<String>,
    },
    Stopped,
    Removed,
    LogsComplete,
    DrainUpdated {
        accepting_deploys: bool,
    },
    OrphanVolumes {
        volumes: Vec<OrphanVolumeView>,
    },
    PrunedVolumes {
        removed: Vec<String>,
        failed: Vec<String>,
    },
    ImageNotFound {
        message: String,
    },
    Error {
        message: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, tag = "type", rename_all = "snake_case")]
pub enum ControlToAgent {
    Welcome {
        node_id: String,
        routes: Vec<RouteEntry>,
        known_apps: Vec<KnownAppState>,
        purge_volume_app_ids: Vec<String>,
        accepting_deploys: bool,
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
#[serde(deny_unknown_fields, tag = "type", rename_all = "snake_case")]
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
#[serde(deny_unknown_fields, tag = "kind", rename_all = "snake_case")]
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
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckBlobsRequest {
    pub digests: Vec<String>,
    pub config_digest: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExistingImageManifest {
    pub image_ref: String,
    pub digest: String,
    pub name: String,
    pub os: String,
    pub arch: String,
    pub uncompressed_size_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckBlobsResponse {
    pub present: Vec<String>,
    pub missing: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub existing_manifest: Option<ExistingImageManifest>,
    pub max_chunk_bytes: u64,
    pub max_image_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StartBlobUploadRequest {
    pub digest: String,
    pub kind: BlobKind,
    pub total_size: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StartBlobUploadResponse {
    pub upload_id: String,
    pub offset: u64,
    pub max_chunk_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BlobUploadChunkResponse {
    pub upload_id: String,
    pub offset: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CompleteBlobUploadResponse {
    pub digest: String,
    pub kind: BlobKind,
    pub size_bytes: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub diff_id: Option<String>,
    pub uncompressed_size: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateImageManifestRequest {
    pub name: String,
    pub config_digest: String,
    pub layers: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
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
#[serde(deny_unknown_fields)]
pub struct NodeImageLayer {
    pub digest: String,
    pub diff_id: String,
    pub size_bytes: u64,
    pub uncompressed_size: u64,
    pub media_type: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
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

/// NDJSON stream event emitted by the HTTP deploy endpoint to CLI / Web Console.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, tag = "event", rename_all = "snake_case")]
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
    fn unknown_fields_and_incomplete_control_messages_are_rejected() {
        assert!(serde_json::from_str::<CreateAgentKeyRequest>(
            r#"{"name":"codex","access":"full","allowed_servers":["one"]}"#
        )
        .is_err());
        assert!(serde_json::from_str::<AppManifest>(r#"{"allow_egress":true}"#).is_err());
        assert!(serde_json::from_str::<AppManifest>(
            r#"{"routes":[{"container_port":80,"host_port":80}]}"#
        )
        .is_err());
        assert!(serde_json::from_str::<ControlToAgent>(
            r#"{"type":"welcome","node_id":"id","routes":[],"known_apps":[]}"#
        )
        .is_err());
        assert!(serde_json::from_str::<AppManifest>("{}").is_ok());
    }

    #[test]
    fn access_level_and_guardrail_defaults() {
        assert_eq!(AccessLevel::Read.as_str(), "read");
        assert_eq!(AccessLevel::Full.as_str(), "full");
        assert!(!AccessLevel::Read.allows_write());
        assert!(AccessLevel::Full.allows_write());

        let g = AgentGuardrails::default();
        assert_eq!(g.max_apps, 5);
        assert_eq!(g.max_memory_mb, 512);
        assert_eq!(g.max_total_memory_mb, 1536);
        assert_eq!(g.max_cpus, 1.0);
        assert_eq!(DEFAULT_CONTAINER_PIDS, 256);
        assert_eq!(MAX_AGENT_PIDS, 1024);
        assert_eq!(DEFAULT_GATEWAY_TIMEOUT_SECS, 120);
    }

    #[test]
    fn format_app_domain_supports_flexible_patterns() {
        assert_eq!(
            format_app_domain("apps.example.com", "my-api"),
            "my-api.apps.example.com"
        );
        assert_eq!(
            format_app_domain("{app}.apps.example.com", "my-api"),
            "my-api.apps.example.com"
        );
        assert_eq!(
            format_app_domain("app-{app}.example.com", "my-api"),
            "app-my-api.example.com"
        );
        assert_eq!(
            format_app_domain("{app}-app.example.com", "my-api"),
            "my-api-app.example.com"
        );
    }

    #[test]
    fn blob_kind_and_image_push_protocol_roundtrip() {
        assert_eq!(BlobKind::Config.as_str(), "config");
        assert_eq!(BlobKind::Layer.as_str(), "layer");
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
}
