use crate::egress_proxy::{parse_berth_proxy_env, EgressProxyHandle};
use crate::oci_proxy::{HubImageClient, LoopbackOciProxy};
use crate::routes::RouteTable;
use crate::wait_flag_true as wait_cancelled;
use anyhow::{anyhow, Context, Result};
use berth_common::{
    check_deploy_image_allowed, is_private_or_special_ip, normalize_oci_arch, normalize_oci_os,
    validate_app_name, validate_health_path, validate_port, validate_sha256_digest, BerthImageRef,
    ContainerMetric, ContainerSpec, HealthMode, ImageRefKind, KnownAppState, NodeCapabilities,
    NodeCommand, NodeCommandResult, OrphanVolumeView, RouteEntry, DEFAULT_ALLOWED_IMAGES,
    MAX_CONTAINER_CPUS, MAX_CONTAINER_MEMORY_MB, MAX_CONTAINER_PIDS, MIN_CONTAINER_CPUS,
    MIN_CONTAINER_MEMORY_MB, MIN_CONTAINER_PIDS,
};
use bollard::container::{
    Config, CreateContainerOptions, ListContainersOptions, LogsOptions, RemoveContainerOptions,
    StartContainerOptions, StatsOptions, StopContainerOptions,
};
use bollard::image::{CreateImageOptions, ListImagesOptions, RemoveImageOptions};
use bollard::models::{
    EndpointSettings, HostConfig, HostConfigLogConfig, Mount, MountPointTypeEnum,
    MountTmpfsOptions, MountTypeEnum, MountVolumeOptions, ResourcesUlimits,
};
use bollard::network::{CreateNetworkOptions, ListNetworksOptions};
use bollard::volume::{CreateVolumeOptions, ListVolumesOptions, RemoveVolumeOptions};
use bollard::Docker;
use futures_util::StreamExt;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex, RwLock as StdRwLock, Weak};
use std::time::{Duration, Instant};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, watch, RwLock as AsyncRwLock, Semaphore};
use tracing::{info, warn};

const MAX_LOG_LINE_BYTES: usize = 8 * 1024;
const MAX_TAIL_LOG_BYTES: usize = 64 * 1024;
const MAX_SHADOWED_IMAGE_VOLUMES: usize = 4;
const MAX_CONCURRENT_PULLS: usize = 4;
const PULL_TIMEOUT_SECS: u64 = 300;
const DNS_LOOKUP_TIMEOUT_SECS: u64 = 10;
const MIN_HEALTH_TIMEOUT_SECS: u32 = 5;
const MAX_HEALTH_TIMEOUT_SECS: u32 = 300;
pub const DEFAULT_MAX_IMAGE_SIZE_MB: u64 = 2048;

#[derive(Debug, Clone)]
pub struct LocalNodeConfig {
    pub allow_runc: bool,
    pub max_image_size_mb: u64,
    pub allowed_images: Vec<String>,
    pub hub_http_url: String,
    pub node_token: String,
    pub accepting_deploys: bool,
}

impl Default for LocalNodeConfig {
    fn default() -> Self {
        Self {
            allow_runc: false,
            max_image_size_mb: DEFAULT_MAX_IMAGE_SIZE_MB,
            allowed_images: DEFAULT_ALLOWED_IMAGES
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
            hub_http_url: String::new(),
            node_token: String::new(),
            accepting_deploys: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalManagedContainer {
    pub container_id: String,
    pub short_id: String,
    pub container_name: String,
    pub app_id: String,
    pub app_name: String,
    pub release_id: String,
    pub image: String,
    pub state: String,
    pub status_text: String,
    pub created: i64,
    pub cpu_percent: f64,
    pub memory_usage_mb: f64,
    pub memory_limit_mb: u64,
    pub egress_disabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StandaloneDockerSnapshot {
    pub docker_version: String,
    pub os: String,
    pub arch: String,
    pub gvisor_available: bool,
    pub total_memory_mb: u64,
    pub cpu_cores: u32,
    pub containers: Vec<LocalManagedContainer>,
    pub orphan_volumes: Vec<OrphanVolumeView>,
}

fn check_accepting_deploys(accepting: bool) -> Result<()> {
    if !accepting {
        return Err(anyhow!(
            "Server is paused (drain mode) and is not accepting new deployments."
        ));
    }
    Ok(())
}

fn is_berth_managed_labels(labels: Option<&HashMap<String, String>>) -> bool {
    labels
        .and_then(|l| l.get("berth.managed"))
        .map(String::as_str)
        == Some("true")
}

fn select_orphan_volumes_to_prune<'a>(
    orphans: &'a [OrphanVolumeView],
    requested_names: &[String],
    all: bool,
) -> Vec<&'a OrphanVolumeView> {
    if all {
        return orphans.iter().collect();
    }
    let wanted: HashSet<&str> = requested_names
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .collect();
    orphans
        .iter()
        .filter(|v| wanted.contains(v.name.as_str()))
        .collect()
}

async fn remove_managed_volume_checked_on(
    docker: &Docker,
    vol: &str,
    force: bool,
) -> Result<ManagedRemoveOutcome> {
    match docker.inspect_volume(vol).await {
        Ok(info) => {
            if !is_berth_managed_labels(Some(&info.labels)) {
                warn!(
                    volume = %vol,
                    "refusing to remove unmanaged Docker volume (missing label berth.managed=true)"
                );
                return Ok(ManagedRemoveOutcome::Unmanaged);
            }
        }
        Err(bollard::errors::Error::DockerResponseServerError {
            status_code: 404, ..
        }) => return Ok(ManagedRemoveOutcome::NotFound),
        Err(err) => return Err(anyhow!("Failed to inspect volume '{vol}': {err}")),
    }
    match docker
        .remove_volume(vol, Some(RemoveVolumeOptions { force }))
        .await
    {
        Ok(()) => Ok(ManagedRemoveOutcome::Removed),
        Err(bollard::errors::Error::DockerResponseServerError {
            status_code: 404, ..
        }) => Ok(ManagedRemoveOutcome::NotFound),
        Err(err) => Err(anyhow!("Failed to remove managed volume '{vol}': {err}")),
    }
}

/// Lists all `berth.managed=true` `berth-data-*` Docker volumes that are NOT mounted by any
/// container (running or stopped) and do NOT belong to any app in `known_app_ids`.
///
/// Scan order is intentionally volumes-first, then containers-second so a container created
/// concurrently after volume listing is still seen as mounting the volume (never falsely flagged
/// as orphaned). Pass `include_sizes = false` during pruning to skip the multi-second `/system/df`
/// call and keep the prune window minimal.
async fn collect_orphan_managed_volumes(
    docker: &Docker,
    known_app_ids: &HashSet<String>,
    include_sizes: bool,
) -> Result<Vec<OrphanVolumeView>> {
    let mut vol_filters = HashMap::new();
    vol_filters.insert("label".to_string(), vec!["berth.managed=true".to_string()]);
    let resp = docker
        .list_volumes(Some(ListVolumesOptions {
            filters: vol_filters,
        }))
        .await
        .context("Failed to list local Berth-managed Docker volumes")?;

    let mut mounted_vol_names: HashSet<String> = HashSet::new();
    let mut container_app_ids: HashSet<String> = HashSet::new();
    let all_containers = docker
        .list_containers(Some(ListContainersOptions::<String> {
            all: true,
            ..Default::default()
        }))
        .await
        .context("Failed to inspect containers while scanning Berth volumes")?;
    for c in all_containers {
        if let Some(mounts) = c.mounts {
            for m in mounts {
                if m.typ == Some(MountPointTypeEnum::VOLUME) {
                    if let Some(name) = m.name {
                        mounted_vol_names.insert(name);
                    }
                }
            }
        }
        if let Some(labels) = c.labels {
            if is_berth_managed_labels(Some(&labels)) {
                if let Some(aid) = labels.get("berth.app_id") {
                    if !aid.is_empty() {
                        container_app_ids.insert(aid.clone());
                    }
                }
            }
        }
    }

    // Best-effort size lookup via Docker `/system/df` only when inspecting (never during prune).
    let mut size_map: HashMap<String, u64> = HashMap::new();
    if include_sizes {
        if let Ok(Ok(df)) = tokio::time::timeout(Duration::from_secs(5), docker.df()).await {
            if let Some(vols) = df.volumes {
                for v in vols {
                    if let Some(usage) = v.usage_data {
                        if usage.size >= 0 {
                            size_map.insert(v.name, usage.size as u64);
                        }
                    }
                }
            }
        }
    }

    let mut out = Vec::new();
    for v in resp.volumes.unwrap_or_default() {
        if !v.name.starts_with("berth-data-") || !is_berth_managed_labels(Some(&v.labels)) {
            continue;
        }
        let app_id = v.labels.get("berth.app_id").cloned().unwrap_or_default();
        let app_name = v
            .labels
            .get("berth.app")
            .cloned()
            .unwrap_or_else(|| v.name.clone());
        if mounted_vol_names.contains(&v.name)
            || (!app_id.is_empty()
                && (known_app_ids.contains(&app_id) || container_app_ids.contains(&app_id)))
        {
            continue;
        }
        let size_bytes = v
            .usage_data
            .as_ref()
            .and_then(|u| (u.size >= 0).then_some(u.size as u64))
            .or_else(|| size_map.get(&v.name).copied());
        out.push(OrphanVolumeView {
            name: v.name,
            app_id,
            app_name,
            size_bytes,
            created_at: v.created_at.unwrap_or_default(),
        });
    }
    out.sort_by(|a, b| {
        a.app_name
            .cmp(&b.app_name)
            .then_with(|| a.name.cmp(&b.name))
    });
    Ok(out)
}

async fn prune_orphan_managed_volumes(
    docker: &Docker,
    known_app_ids: &HashSet<String>,
    requested_names: &[String],
    all: bool,
) -> Result<(Vec<String>, Vec<String>)> {
    let orphans = collect_orphan_managed_volumes(docker, known_app_ids, false).await?;
    let targets = select_orphan_volumes_to_prune(&orphans, requested_names, all);
    let mut removed = Vec::new();
    let mut failed = Vec::new();
    for vol in targets {
        // Use force: false so Docker Engine itself refuses removal if a container mounted it concurrently.
        match remove_managed_volume_checked_on(docker, &vol.name, false).await {
            Ok(ManagedRemoveOutcome::Removed | ManagedRemoveOutcome::NotFound) => {
                removed.push(vol.name.clone());
            }
            Ok(ManagedRemoveOutcome::Unmanaged) => {
                failed.push(format!("{}: not managed by Berth", vol.name));
            }
            Err(err) => {
                failed.push(format!("{}: {err}", vol.name));
            }
        }
    }
    Ok((removed, failed))
}

async fn connect_standalone_docker(docker_socket: Option<&str>) -> Result<Docker> {
    let docker = match docker_socket.map(str::trim).filter(|s| !s.is_empty()) {
        Some(path) => Docker::connect_with_local(path, 120, bollard::API_DEFAULT_VERSION)
            .with_context(|| format!("Failed to connect to local Docker socket '{path}'"))?,
        None => Docker::connect_with_local_defaults()
            .context("Failed to connect to local Docker Engine")?,
    };
    docker
        .negotiate_version()
        .await
        .context("Docker Engine is unreachable; ensure Docker is running")
}

async fn collect_local_managed_containers(docker: &Docker) -> Result<Vec<LocalManagedContainer>> {
    let mut filters = HashMap::new();
    filters.insert("label".to_string(), vec!["berth.managed=true".to_string()]);
    let containers = docker
        .list_containers(Some(ListContainersOptions {
            all: true,
            filters,
            ..Default::default()
        }))
        .await
        .context("Failed to list local Berth-managed Docker containers")?;

    let docker_ref = docker.clone();
    let collected = futures_util::stream::iter(containers)
        .map(|c| {
            let docker = docker_ref.clone();
            async move {
                let labels = c.labels.unwrap_or_default();
                let cid = c.id.unwrap_or_default();
                if cid.is_empty() {
                    return None;
                }
                let short_id = cid.chars().take(12).collect::<String>();
                let container_name = c
                    .names
                    .as_ref()
                    .and_then(|names| names.first())
                    .map(|n| n.trim_start_matches('/').to_string())
                    .unwrap_or_else(|| short_id.clone());
                let app_id = labels.get("berth.app_id").cloned().unwrap_or_default();
                let app_name = labels
                    .get("berth.app")
                    .cloned()
                    .unwrap_or_else(|| container_name.clone());
                let release_id = labels.get("berth.release").cloned().unwrap_or_default();
                let image = c.image.unwrap_or_default();
                let status_text = c.status.unwrap_or_default();
                let created = c.created.unwrap_or(0);
                let mut state = c
                    .state
                    .unwrap_or_else(|| "unknown".into())
                    .to_ascii_lowercase();
                let mut memory_limit_mb = 0u64;
                let egress_disabled = labels
                    .get("berth.egress")
                    .map(|v| v != "proxy")
                    .unwrap_or(true);

                if let Ok(inspect) = docker.inspect_container(&cid, None).await {
                    if let Some(st) = inspect.state {
                        if st.oom_killed == Some(true) {
                            state = "oom_killed".into();
                        }
                    }
                    if let Some(hc) = inspect.host_config {
                        memory_limit_mb = hc.memory.unwrap_or(0).max(0) as u64 / (1024 * 1024);
                    }
                }

                let (cpu_percent, memory_usage_mb) = if state == "running" {
                    let mut st_stream = docker.stats(
                        &cid,
                        Some(StatsOptions {
                            stream: false,
                            one_shot: true,
                        }),
                    );
                    if let Some(Ok(stat)) = st_stream.next().await {
                        let mem_used = stat.memory_stats.usage.unwrap_or(0) as f64;
                        let mem_mb = (mem_used / (1024.0 * 1024.0) * 10.0).round() / 10.0;
                        let cur_total = stat.cpu_stats.cpu_usage.total_usage;
                        let cur_sys = stat.cpu_stats.system_cpu_usage.unwrap_or(0);
                        let pre_total = stat.precpu_stats.cpu_usage.total_usage;
                        let pre_sys = stat.precpu_stats.system_cpu_usage.unwrap_or(0);
                        let online_cpus = stat.cpu_stats.online_cpus.unwrap_or(1).max(1) as f64;
                        let cpu = if pre_sys > 0 && cur_sys > pre_sys && cur_total >= pre_total {
                            let cpu_delta = cur_total.saturating_sub(pre_total);
                            let sys_delta = cur_sys.saturating_sub(pre_sys);
                            ((cpu_delta as f64 / sys_delta as f64) * online_cpus * 100.0 * 10.0)
                                .round()
                                / 10.0
                        } else {
                            0.0
                        };
                        (cpu, mem_mb)
                    } else {
                        (0.0, 0.0)
                    }
                } else {
                    (0.0, 0.0)
                };

                Some(LocalManagedContainer {
                    container_id: cid,
                    short_id,
                    container_name,
                    app_id,
                    app_name,
                    release_id,
                    image,
                    state,
                    status_text,
                    created,
                    cpu_percent,
                    memory_usage_mb,
                    memory_limit_mb,
                    egress_disabled,
                })
            }
        })
        .buffer_unordered(8)
        .collect::<Vec<_>>()
        .await;

    let mut out: Vec<LocalManagedContainer> = collected.into_iter().flatten().collect();
    out.sort_by(|a, b| {
        a.app_name
            .cmp(&b.app_name)
            .then_with(|| b.release_id.cmp(&a.release_id))
            .then_with(|| a.container_id.cmp(&b.container_id))
    });
    Ok(out)
}

/// Directly inspects local Docker Engine, Berth-managed containers, and orphaned `/data` volumes
/// without requiring `berth-node` daemon or `berth-hub` to be running.
pub async fn inspect_local_containers_standalone(
    docker_socket: Option<&str>,
) -> Result<StandaloneDockerSnapshot> {
    let docker = connect_standalone_docker(docker_socket).await?;
    let info = docker
        .info()
        .await
        .context("Docker Engine is unreachable; ensure Docker is running")?;

    let docker_version = info.server_version.unwrap_or_else(|| "unknown".into());
    let total_memory_mb = info.mem_total.unwrap_or(0).max(0) as u64 / (1024 * 1024);
    let cpu_cores = info.ncpu.unwrap_or(1).max(1) as u32;
    let os = normalize_oci_os(info.os_type.as_deref().unwrap_or("linux"));
    let arch = normalize_oci_arch(
        info.architecture
            .as_deref()
            .unwrap_or(std::env::consts::ARCH),
    );
    let runtimes = info.runtimes.unwrap_or_default();
    let gvisor_available = is_runsc_usable(&runtimes);
    let containers = collect_local_managed_containers(&docker).await?;
    let orphan_volumes = collect_orphan_managed_volumes(&docker, &HashSet::new(), true).await?;

    Ok(StandaloneDockerSnapshot {
        docker_version,
        os,
        arch,
        gvisor_available,
        total_memory_mb,
        cpu_cores,
        containers,
        orphan_volumes,
    })
}

/// Summary of Berth-managed Docker resources removed during `berth-node uninstall`.
#[derive(Debug, Default)]
pub struct PurgeDockerReport {
    pub removed_containers: Vec<String>,
    pub removed_networks: Vec<String>,
    pub removed_volumes: Vec<String>,
    pub removed_images: Vec<String>,
    pub errors: Vec<String>,
}

/// Prunes orphaned `berth.managed=true` Docker volumes locally (only volumes not mounted by any container).
pub async fn prune_orphan_volumes_standalone(
    docker_socket: Option<&str>,
    volume_names: &[String],
    all: bool,
) -> Result<(Vec<String>, Vec<String>)> {
    let docker = connect_standalone_docker(docker_socket).await?;
    prune_orphan_managed_volumes(&docker, &HashSet::new(), volume_names, all).await
}

/// Purges all Berth-managed Docker containers, isolated networks, `/data` volumes, and `berth/*`
/// release image tags on the local Docker daemon. Never touches unmanaged resources.
pub async fn purge_managed_docker_resources_standalone(
    docker_socket: Option<&str>,
) -> Result<PurgeDockerReport> {
    let docker = connect_standalone_docker(docker_socket).await?;
    let mut report = PurgeDockerReport::default();

    let mut managed_filter = HashMap::new();
    managed_filter.insert("label".to_string(), vec!["berth.managed=true".to_string()]);

    // Force-remove all Berth-managed containers.
    match docker
        .list_containers(Some(ListContainersOptions {
            all: true,
            filters: managed_filter.clone(),
            ..Default::default()
        }))
        .await
    {
        Ok(containers) => {
            for c in containers {
                if !is_berth_managed_labels(c.labels.as_ref()) {
                    continue;
                }
                let Some(id) = c.id.as_deref() else {
                    continue;
                };
                let label = c
                    .names
                    .as_deref()
                    .and_then(|ns| ns.first())
                    .map(|n| n.trim_start_matches('/').to_string())
                    .filter(|n| !n.is_empty())
                    .unwrap_or_else(|| id.chars().take(12).collect());
                match docker
                    .remove_container(
                        id,
                        Some(RemoveContainerOptions {
                            force: true,
                            v: false,
                            ..Default::default()
                        }),
                    )
                    .await
                {
                    Ok(()) => report.removed_containers.push(label),
                    Err(bollard::errors::Error::DockerResponseServerError {
                        status_code: 404,
                        ..
                    }) => {}
                    Err(err) => report.errors.push(format!("container '{label}': {err}")),
                }
            }
        }
        Err(err) => report.errors.push(format!("list Berth containers: {err}")),
    }

    // Remove all Berth-managed isolated networks.
    match docker
        .list_networks(Some(ListNetworksOptions {
            filters: managed_filter.clone(),
        }))
        .await
    {
        Ok(networks) => {
            for net in networks {
                if !is_berth_managed_labels(net.labels.as_ref()) {
                    continue;
                }
                let Some(id) = net.id.as_deref() else {
                    continue;
                };
                let label = net
                    .name
                    .as_deref()
                    .filter(|n| !n.is_empty())
                    .unwrap_or(id)
                    .to_string();
                match docker.remove_network(id).await {
                    Ok(()) => report.removed_networks.push(label),
                    Err(bollard::errors::Error::DockerResponseServerError {
                        status_code: 404,
                        ..
                    }) => {}
                    Err(err) => report.errors.push(format!("network '{label}': {err}")),
                }
            }
        }
        Err(err) => report.errors.push(format!("list Berth networks: {err}")),
    }

    // Remove all Berth-managed `/data` volumes (re-verified by label before deletion).
    match docker
        .list_volumes(Some(ListVolumesOptions {
            filters: managed_filter,
        }))
        .await
    {
        Ok(resp) => {
            for vol in resp.volumes.unwrap_or_default() {
                if !is_berth_managed_labels(Some(&vol.labels)) {
                    continue;
                }
                match remove_managed_volume_checked_on(&docker, &vol.name, true).await {
                    Ok(ManagedRemoveOutcome::Removed) => report.removed_volumes.push(vol.name),
                    Ok(ManagedRemoveOutcome::NotFound | ManagedRemoveOutcome::Unmanaged) => {}
                    Err(err) => report.errors.push(format!("volume '{}': {err}", vol.name)),
                }
            }
        }
        Err(err) => report.errors.push(format!("list Berth volumes: {err}")),
    }

    // Remove all `berth/<app>:<release>` local release image tags.
    let mut img_filters = HashMap::new();
    img_filters.insert("reference".to_string(), vec!["berth/*".to_string()]);
    match docker
        .list_images(Some(ListImagesOptions {
            filters: img_filters,
            ..Default::default()
        }))
        .await
    {
        Ok(images) => {
            let mut seen_tags = HashSet::new();
            for img in images {
                for tag in img.repo_tags {
                    if !seen_tags.insert(tag.clone()) {
                        continue;
                    }
                    let Some(rest) = tag.strip_prefix("berth/") else {
                        continue;
                    };
                    let Some((app_name, _)) = rest.split_once(':') else {
                        continue;
                    };
                    if validate_managed_image_tag(app_name, &tag).is_err() {
                        continue;
                    }
                    match docker
                        .remove_image(
                            &tag,
                            Some(RemoveImageOptions {
                                force: true,
                                noprune: false,
                            }),
                            None,
                        )
                        .await
                    {
                        Ok(_) => report.removed_images.push(tag),
                        Err(bollard::errors::Error::DockerResponseServerError {
                            status_code: 404,
                            ..
                        }) => {}
                        Err(err) => report.errors.push(format!("image '{tag}': {err}")),
                    }
                }
            }
        }
        Err(err) => report.errors.push(format!("list Berth images: {err}")),
    }

    Ok(report)
}

pub fn container_name(app_name: &str, release_id: &str) -> String {
    format!("berth-app-{app_name}-{release_id}")
}

pub fn image_tag(app_name: &str, release_id: &str) -> String {
    format!("berth/{app_name}:{release_id}")
}

/// Validates a Hub-supplied app name verbatim via `validate_app_name` (rejecting surrounding
/// whitespace, path traversal, uppercase/special chars, and reserved names).
pub fn validate_safe_app_name(raw: &str) -> Result<()> {
    let normalized =
        validate_app_name(raw).map_err(|e| anyhow!("Invalid app name '{raw}': {e}"))?;
    if normalized != raw {
        return Err(anyhow!(
            "App name '{raw}' must not contain leading or trailing whitespace."
        ));
    }
    Ok(())
}

/// Validates a Hub-supplied opaque identifier (`app_id`, `release_id`, etc.) before interpolating
/// it into Docker Engine API paths or label filters. Enforces 1..=128 ASCII characters from
/// `[A-Za-z0-9._-]`, strictly rejecting `.`, `..`, path separators, URL delimiters (`?`, `#`, `%`),
/// and whitespace.
pub fn validate_safe_id(raw: &str, kind: &str) -> Result<()> {
    if raw.is_empty()
        || raw.len() > 128
        || raw == "."
        || raw == ".."
        || raw.contains("..")
        || !raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(anyhow!(
            "Invalid {kind} '{raw}': expected 1-128 characters of [A-Za-z0-9._-] without '..'."
        ));
    }
    Ok(())
}

/// Node-side defense-in-depth validation of `ContainerSpec` identifiers, network probe fields,
/// resource cgroup limits, and health timeout bounds so a compromised Hub cannot disable cgroup
/// limits, overflow `i64` byte math, pin workers, or trigger path traversal / SSRF.
pub fn validate_container_spec_bounds(spec: &ContainerSpec) -> Result<()> {
    validate_safe_app_name(&spec.app_name)?;
    validate_safe_id(&spec.app_id, "app_id")?;
    validate_safe_id(&spec.release_id, "release_id")?;
    validate_port(spec.port).map_err(|e| anyhow!("{e}"))?;
    validate_health_path(&spec.health_path).map_err(|e| anyhow!("{e}"))?;
    if !(MIN_CONTAINER_MEMORY_MB..=MAX_CONTAINER_MEMORY_MB).contains(&spec.memory_mb) {
        return Err(anyhow!(
            "Container memory_mb ({}) is outside node-allowed bounds ({MIN_CONTAINER_MEMORY_MB}..={MAX_CONTAINER_MEMORY_MB}).",
            spec.memory_mb
        ));
    }
    i64::from(spec.memory_mb)
        .checked_mul(1024 * 1024)
        .ok_or_else(|| {
            anyhow!(
                "Container memory_mb ({}) overflowed byte conversion.",
                spec.memory_mb
            )
        })?;
    if !spec.cpus.is_finite() || !(MIN_CONTAINER_CPUS..=MAX_CONTAINER_CPUS).contains(&spec.cpus) {
        return Err(anyhow!(
            "Container cpus ({}) is outside node-allowed bounds ({MIN_CONTAINER_CPUS}..={MAX_CONTAINER_CPUS}).",
            spec.cpus
        ));
    }
    if !(MIN_CONTAINER_PIDS..=MAX_CONTAINER_PIDS).contains(&spec.pids_limit) {
        return Err(anyhow!(
            "Container pids_limit ({}) is outside node-allowed bounds ({MIN_CONTAINER_PIDS}..={MAX_CONTAINER_PIDS}).",
            spec.pids_limit
        ));
    }
    if !(MIN_HEALTH_TIMEOUT_SECS..=MAX_HEALTH_TIMEOUT_SECS).contains(&spec.health_timeout) {
        return Err(anyhow!(
            "Container health_timeout ({}s) is outside node-allowed bounds ({MIN_HEALTH_TIMEOUT_SECS}..={MAX_HEALTH_TIMEOUT_SECS}s).",
            spec.health_timeout
        ));
    }
    Ok(())
}

/// Constructs and strictly validates the HTTP health-check URL targeting container `(ip, port)`,
/// ensuring `spec.health_path` cannot inject `@host`, scheme, or port overrides (SSRF guard).
fn build_verified_http_health_url(
    ip: &str,
    port: u16,
    raw_health_path: &str,
) -> Result<reqwest::Url> {
    validate_port(port).map_err(|e| anyhow!("{e}"))?;
    let health_path = validate_health_path(raw_health_path).map_err(|e| anyhow!("{e}"))?;
    let parsed_ip: IpAddr = ip
        .parse()
        .with_context(|| format!("Invalid container IP address '{ip}' for health check"))?;
    let expected_host = match parsed_ip {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => format!("[{v6}]"),
    };
    let host_port = format_http_host_port(ip, port);
    let url_str = format!("http://{host_port}{health_path}");
    let parsed = reqwest::Url::parse(&url_str)
        .with_context(|| format!("Invalid health check URL for container {host_port}"))?;
    if parsed.scheme() != "http"
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.host_str() != Some(expected_host.as_str())
        || parsed.port_or_known_default() != Some(port)
    {
        return Err(anyhow!(
            "Refusing health check URL with mismatched authority for container {host_port}."
        ));
    }
    Ok(parsed)
}

/// Validates that `tag` is a Berth-managed release image tag strictly scoped to `berth/<app_name>:<suffix>`,
/// where `app_name` passes `validate_safe_app_name` and `<suffix>` passes `validate_safe_id`.
pub fn validate_managed_image_tag(app_name: &str, tag: &str) -> Result<()> {
    validate_safe_app_name(app_name)?;
    let prefix = format!("berth/{app_name}:");
    let Some(suffix) = tag.strip_prefix(&prefix) else {
        return Err(anyhow!(
            "Refusing unmanaged image tag '{tag}': expected Berth-managed tag under '{prefix}*'."
        ));
    };
    validate_safe_id(suffix, "Berth-managed image tag suffix")
        .map_err(|_| anyhow!("Refusing invalid Berth-managed image tag '{tag}': tag suffix must be 1-128 characters of [A-Za-z0-9._-] without '..'."))?;
    Ok(())
}

/// Returns `true` iff `repo_tags` contains at least one valid Berth-managed `berth/<app>:<tag>` tag.
fn has_berth_managed_repo_tag(repo_tags: Option<&[String]>) -> bool {
    repo_tags.is_some_and(|tags| {
        tags.iter().any(|t| {
            let Some(rest) = t.strip_prefix("berth/") else {
                return false;
            };
            let Some((app_name, _)) = rest.split_once(':') else {
                return false;
            };
            validate_managed_image_tag(app_name, t).is_ok()
        })
    })
}

/// Returns `true` iff a local Docker image inspected by `expected_config_digest` is safe to reuse
/// via the Berth local cache fast-path: the digest is a valid `sha256:...` digest, Docker's
/// inspected image `id` matches `expected_config_digest` verbatim, and the image already carries a
/// valid `berth/<app>:<tag>` repo tag.
fn can_reuse_local_berth_image_cache(
    expected_config_digest: &str,
    inspect_id: Option<&str>,
    repo_tags: Option<&[String]>,
) -> bool {
    validate_sha256_digest(expected_config_digest).is_ok()
        && inspect_id == Some(expected_config_digest)
        && has_berth_managed_repo_tag(repo_tags)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ManagedRemoveOutcome {
    Removed,
    NotFound,
    Unmanaged,
}

fn validate_cleanup_release_image_tag<'a>(
    app_name: &str,
    image_tag: &'a str,
) -> Result<Option<&'a str>> {
    if image_tag.is_empty() {
        return Ok(None);
    }
    validate_managed_image_tag(app_name, image_tag)?;
    Ok(Some(image_tag))
}

fn collect_managed_remove_image_tags(
    app_name: &str,
    hub_image_tags: &[String],
    release_ids: &[String],
    discovered_repo_tags: &[String],
) -> Vec<String> {
    let mut tags: HashSet<String> = HashSet::new();
    for tag in hub_image_tags {
        if tag.is_empty() {
            continue;
        }
        if validate_managed_image_tag(app_name, tag).is_ok() {
            tags.insert(tag.clone());
        } else {
            warn!(
                app = %app_name,
                tag = %tag,
                "ignoring non-managed image tag in Remove command"
            );
        }
    }
    for rel in release_ids {
        let candidate = image_tag(app_name, rel);
        if validate_managed_image_tag(app_name, &candidate).is_ok() {
            tags.insert(candidate);
        }
    }
    for tag in discovered_repo_tags {
        if validate_managed_image_tag(app_name, tag).is_ok() {
            tags.insert(tag.clone());
        }
    }
    let mut out: Vec<String> = tags.into_iter().collect();
    out.sort();
    out
}

pub fn network_name(app_id: &str) -> String {
    format!("berth-net-{app_id}-isolated")
}

fn extract_network_gateway(info: &bollard::models::Network) -> Option<IpAddr> {
    let configs = info.ipam.as_ref()?.config.as_ref()?;
    for cfg in configs {
        if let Some(gw) = cfg.gateway.as_deref().map(str::trim) {
            if let Ok(ip) = gw.parse::<IpAddr>() {
                return Some(ip);
            }
        }
    }
    None
}

fn is_proxy_override_env_key(key: &str) -> bool {
    matches!(
        key.to_ascii_lowercase().as_str(),
        "http_proxy" | "https_proxy" | "all_proxy" | "no_proxy" | "node_use_env_proxy"
    )
}

pub fn volume_name(app_id: &str) -> String {
    format!("berth-data-{app_id}")
}

fn format_http_host_port(ip: &str, port: u16) -> String {
    if ip.contains(':') && !ip.starts_with('[') {
        format!("[{ip}]:{port}")
    } else {
        format!("{ip}:{port}")
    }
}

fn truncate_log_line(line: &str, max_bytes: usize) -> String {
    if line.len() <= max_bytes {
        return line.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !line.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...[truncated]", &line[..end])
}

fn normalize_volume_path(raw: &str) -> Result<String> {
    if raw != raw.trim() {
        return Err(anyhow!(
            "OCI image declares VOLUME path with leading or trailing whitespace '{raw}'."
        ));
    }
    if !raw.starts_with('/') {
        return Err(anyhow!(
            "OCI image declares non-absolute VOLUME path '{raw}'."
        ));
    }
    if raw.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(anyhow!(
            "OCI image declares VOLUME path with control characters."
        ));
    }
    let mut segments = Vec::new();
    for seg in raw.split('/') {
        if seg.is_empty() {
            continue;
        }
        if seg == "." || seg == ".." {
            return Err(anyhow!("OCI image declares unsafe VOLUME path '{raw}'."));
        }
        segments.push(seg);
    }
    if segments.is_empty() {
        return Err(anyhow!("OCI image cannot declare VOLUME '/' (root)."));
    }
    Ok(format!("/{}", segments.join("/")))
}

fn is_root_image_user(user: Option<&str>) -> bool {
    let Some(raw) = user.map(str::trim).filter(|s| !s.is_empty()) else {
        return true;
    };
    let uid_part = raw.split(':').next().unwrap_or(raw).trim();
    uid_part.eq_ignore_ascii_case("root") || uid_part == "0"
}

fn validate_resolved_registry_ips(host: &str, ips: &[IpAddr]) -> Result<()> {
    if ips.is_empty() {
        return Err(anyhow!(
            "Registry host '{host}' did not resolve to any IP addresses."
        ));
    }
    for &ip in ips {
        if is_private_or_special_ip(ip) {
            return Err(anyhow!(
                "Registry host '{host}' resolved to private or special IP {ip}, which is blocked by wildcard '*' policy. Add '{host}' explicitly to --allowed-images if this internal registry is trusted."
            ));
        }
    }
    Ok(())
}

async fn verify_public_registry_dns(
    host: &str,
    port: u16,
    cancel_rx: &mut watch::Receiver<bool>,
) -> Result<()> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return validate_resolved_registry_ips(host, &[ip]);
    }
    let lookup = tokio::select! {
        biased;
        _ = wait_cancelled(cancel_rx) => {
            return Err(anyhow!("Deployment cancelled during registry DNS check"));
        }
        res = tokio::time::timeout(
            Duration::from_secs(DNS_LOOKUP_TIMEOUT_SECS),
            tokio::net::lookup_host((host, port)),
        ) => res,
    };
    let addrs = lookup
        .with_context(|| format!("Timed out resolving registry host '{host}'"))?
        .with_context(|| format!("Failed to resolve registry host '{host}'"))?;
    let ips: Vec<IpAddr> = addrs.map(|sa| sa.ip()).collect();
    validate_resolved_registry_ips(host, &ips)
}

/// Builds a bounded `Type=tmpfs` mount for `HostConfig.Mounts`.
///
/// `MountTmpfsOptions.options` is intentionally `None`: Moby strictly rejects VFS mount flags
/// (`noexec`, `nosuid`, `nodev`) in `TmpfsOptions.Options` on Docker API >= 1.46 because Docker
/// Engine unconditionally enforces `rw,nosuid,nodev,noexec` on Linux `Type=tmpfs` mounts.
fn tmpfs_mount(target: &str, size_bytes: i64) -> Mount {
    Mount {
        target: Some(target.to_string()),
        typ: Some(MountTypeEnum::TMPFS),
        read_only: Some(false),
        tmpfs_options: Some(MountTmpfsOptions {
            size_bytes: Some(size_bytes),
            mode: Some(0o1777),
            options: None,
        }),
        ..Default::default()
    }
}

/// Computes which local Berth-managed release image tags for `app_name` are safe to prune while
/// preserving:
/// - `active_tag`
/// - `previous_tag`
/// - at most `keep` most recent unique managed tags (including `active_tag`), given
///   `known_image_tags` in chronological order (oldest -> newest).
///
/// Any tag that does not match `berth/<app_name>:<safe-tag>` is strictly ignored.
pub fn select_image_tags_to_prune(
    app_name: &str,
    active_tag: &str,
    previous_tag: Option<&str>,
    known_image_tags: &[String],
    keep: usize,
) -> Vec<String> {
    // Deduplicate while keeping the latest position of each Berth-managed image tag for this app,
    // with active_tag newest. Non-managed or cross-app tags are ignored so a compromised Hub can
    // never cause non-Berth host images to be pruned.
    let mut unique_rev: Vec<String> = Vec::new();
    let mut seen: HashSet<&str> = HashSet::new();
    let active_trimmed = active_tag.trim();
    if validate_managed_image_tag(app_name, active_trimmed).is_ok() && seen.insert(active_trimmed) {
        unique_rev.push(active_trimmed.to_string());
    }
    for tag in known_image_tags.iter().rev() {
        let t = tag.trim();
        if t.is_empty() {
            continue;
        }
        if validate_managed_image_tag(app_name, t).is_err() {
            warn!(
                app = %app_name,
                tag = %t,
                "ignoring non-managed image tag during release image pruning"
            );
            continue;
        }
        if seen.insert(t) {
            unique_rev.push(t.to_string());
        }
    }
    unique_rev.reverse();

    if unique_rev.len() <= keep {
        return Vec::new();
    }
    let cutoff = unique_rev.len().saturating_sub(keep);
    unique_rev[..cutoff]
        .iter()
        .filter(|tag| tag.as_str() != active_trimmed && previous_tag != Some(tag.as_str()))
        .cloned()
        .collect()
}

/// Verifies that `runsc` is both registered in Docker Engine and backed by an existing binary on disk.
/// Catches stale `/etc/docker/daemon.json` entries whose `runsc` binary was removed or never installed.
fn is_runsc_usable(runtimes: &HashMap<String, bollard::models::Runtime>) -> bool {
    let Some(rt) = runtimes.get("runsc") else {
        return false;
    };
    match rt.path.as_deref().map(str::trim).filter(|p| !p.is_empty()) {
        Some(path) => std::path::Path::new(path).is_file(),
        None => {
            ["/usr/bin/runsc", "/usr/local/bin/runsc", "/sbin/runsc"]
                .iter()
                .any(|p| std::path::Path::new(p).is_file())
                || std::env::var_os("PATH").is_some_and(|paths| {
                    std::env::split_paths(&paths).any(|dir| dir.join("runsc").is_file())
                })
        }
    }
}

pub struct LocalNode {
    docker: Docker,
    hub_client: Option<HubImageClient>,
    health_http: reqwest::Client,
    node_os: String,
    node_arch: String,
    accepting_deploys: Arc<AtomicBool>,
    host_drained: bool,
    config: LocalNodeConfig,
    routes: RouteTable,
    pull_slots: Arc<Semaphore>,
    pull_locks: StdMutex<HashMap<String, Weak<tokio::sync::Mutex<()>>>>,
    egress_proxies: StdMutex<HashMap<String, (String, EgressProxyHandle)>>,
    stopping_containers: StdMutex<HashMap<String, usize>>,
    in_flight_apps: StdMutex<HashMap<String, usize>>,
    volume_op_lock: AsyncRwLock<()>,
    egress_lifecycle_gen: AtomicU64,
    effective_runtime: StdRwLock<String>,
    cpu_samples: StdRwLock<HashMap<String, (u64, u64)>>,
}

struct StoppingGuard<'a> {
    counts: &'a StdMutex<HashMap<String, usize>>,
    name: String,
}

impl<'a> StoppingGuard<'a> {
    fn single(counts: &'a StdMutex<HashMap<String, usize>>, name: String) -> Self {
        let clean = name.trim_start_matches('/').to_string();
        if let Ok(mut g) = counts.lock() {
            *g.entry(clean.clone()).or_insert(0) += 1;
        }
        Self {
            counts,
            name: clean,
        }
    }
}

impl Drop for StoppingGuard<'_> {
    fn drop(&mut self) {
        if let Ok(mut g) = self.counts.lock() {
            if let Some(cnt) = g.get_mut(&self.name) {
                if *cnt <= 1 {
                    g.remove(&self.name);
                } else {
                    *cnt -= 1;
                }
            }
        }
    }
}

struct ActiveAppGuard<'a> {
    counts: &'a StdMutex<HashMap<String, usize>>,
    app_id: String,
}

impl<'a> ActiveAppGuard<'a> {
    fn enter(counts: &'a StdMutex<HashMap<String, usize>>, app_id: &str) -> Self {
        if let Ok(mut g) = counts.lock() {
            *g.entry(app_id.to_string()).or_insert(0) += 1;
        }
        Self {
            counts,
            app_id: app_id.to_string(),
        }
    }
}

impl Drop for ActiveAppGuard<'_> {
    fn drop(&mut self) {
        if let Ok(mut g) = self.counts.lock() {
            if let Some(cnt) = g.get_mut(&self.app_id) {
                if *cnt <= 1 {
                    g.remove(&self.app_id);
                } else {
                    *cnt -= 1;
                }
            }
        }
    }
}

/// Atomically registers a reconciled egress proxy only if no stop/remove operation is currently
/// active on `cname` and no egress-proxy drop occurred since `gen_before`.
/// Lock ordering is always `stopping_containers` -> `egress_proxies` (never inverted).
fn try_insert_reconciled_proxy<T>(
    stopping_containers: &StdMutex<HashMap<String, usize>>,
    egress_proxies: &StdMutex<HashMap<String, (String, T)>>,
    egress_lifecycle_gen: &AtomicU64,
    gen_before: u64,
    cname: &str,
    app_id: String,
    handle: T,
) -> bool {
    let Ok(stopping) = stopping_containers.lock() else {
        return false;
    };
    if stopping.contains_key(cname) {
        return false;
    }
    let Ok(mut map) = egress_proxies.lock() else {
        return false;
    };
    if egress_lifecycle_gen.load(Ordering::SeqCst) != gen_before {
        return false;
    }
    if map.contains_key(cname) {
        return false;
    }
    map.insert(cname.to_string(), (app_id, handle));
    true
}

impl LocalNode {
    pub async fn connect(
        config: LocalNodeConfig,
        routes: RouteTable,
    ) -> Result<(Self, NodeCapabilities)> {
        let docker = Docker::connect_with_local_defaults()
            .context("Failed to connect to local Docker Engine")?;
        let docker = docker
            .negotiate_version()
            .await
            .context("Docker Engine is unreachable; ensure Docker is running")?;
        let info = docker
            .info()
            .await
            .context("Docker Engine is unreachable; ensure Docker is running")?;

        let docker_version = info.server_version.unwrap_or_else(|| "unknown".into());
        let total_memory_mb = info.mem_total.unwrap_or(0).max(0) as u64 / (1024 * 1024);
        let cpu_cores = info.ncpu.unwrap_or(1).max(1) as u32;
        let node_os = normalize_oci_os(info.os_type.as_deref().unwrap_or("linux"));
        let node_arch = normalize_oci_arch(
            info.architecture
                .as_deref()
                .unwrap_or(std::env::consts::ARCH),
        );
        let hub_client = if !config.hub_http_url.trim().is_empty() {
            Some(HubImageClient::new(
                config.hub_http_url.clone(),
                config.node_token.clone(),
            )?)
        } else {
            None
        };
        let health_http = reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(2))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .context("Failed to initialize health-check HTTP client")?;

        let runtimes = info.runtimes.unwrap_or_default();
        let gvisor_available = is_runsc_usable(&runtimes);

        let (effective_runtime, enforced_sandbox) = if gvisor_available {
            ("runsc".to_string(), true)
        } else if config.allow_runc {
            if runtimes.contains_key("runsc") {
                warn!("Docker lists 'runsc' runtime but the runsc binary is missing on disk; falling back to hardened 'runc'");
            } else {
                info!("gVisor 'runsc' is not registered; using hardened standard Docker 'runc'");
            }
            ("runc".to_string(), false)
        } else {
            return Err(anyhow!(
                "Required sandbox OCI runtime 'runsc' is not available on this host.\n\
                 Install gVisor (runsc) and register it with `runsc install && systemctl restart docker`,\n\
                 or pass `--allow-runc` only on a trusted development host."
            ));
        };

        let accepting_deploys = Arc::new(AtomicBool::new(config.accepting_deploys));
        let caps = NodeCapabilities {
            docker_version,
            configured_runtime: effective_runtime.clone(),
            gvisor_available,
            runtime_enforced_sandbox: enforced_sandbox,
            total_memory_mb,
            used_memory_mb: 0,
            cpu_cores,
            used_cpu_percent: 0.0,
            os: node_os.clone(),
            arch: node_arch.clone(),
            allowed_images: config.allowed_images.clone(),
            max_image_size_mb: config.max_image_size_mb,
            accepting_deploys: config.accepting_deploys,
            host_drained: !config.accepting_deploys,
        };

        let node = Self {
            docker,
            hub_client,
            health_http,
            node_os,
            node_arch,
            accepting_deploys,
            host_drained: !config.accepting_deploys,
            pull_slots: Arc::new(Semaphore::new(MAX_CONCURRENT_PULLS)),
            pull_locks: StdMutex::new(HashMap::new()),
            egress_proxies: StdMutex::new(HashMap::new()),
            stopping_containers: StdMutex::new(HashMap::new()),
            in_flight_apps: StdMutex::new(HashMap::new()),
            volume_op_lock: AsyncRwLock::new(()),
            egress_lifecycle_gen: AtomicU64::new(0),
            config,
            routes,
            effective_runtime: StdRwLock::new(effective_runtime),
            cpu_samples: StdRwLock::new(HashMap::new()),
        };

        node.reconcile_egress_proxies().await;
        Ok((node, caps))
    }

    pub fn set_hub_credentials(&mut self, hub_http_url: String, node_token: String) -> Result<()> {
        self.config.hub_http_url = hub_http_url.clone();
        self.config.node_token = node_token.clone();
        self.hub_client = if !hub_http_url.trim().is_empty() {
            Some(HubImageClient::new(hub_http_url, node_token)?)
        } else {
            None
        };
        Ok(())
    }

    fn drop_egress_proxy(&self, container_name: &str) {
        let clean = container_name.trim_start_matches('/');
        if let Ok(mut map) = self.egress_proxies.lock() {
            map.remove(clean);
            self.egress_lifecycle_gen.fetch_add(1, Ordering::SeqCst);
        } else {
            self.egress_lifecycle_gen.fetch_add(1, Ordering::SeqCst);
        }
    }

    fn drop_app_egress_proxies(&self, app_id: &str) {
        if let Ok(mut map) = self.egress_proxies.lock() {
            retain_proxies_except_app(&mut map, app_id);
            self.egress_lifecycle_gen.fetch_add(1, Ordering::SeqCst);
        } else {
            self.egress_lifecycle_gen.fetch_add(1, Ordering::SeqCst);
        }
    }

    /// Idempotently ensures every currently running `berth.managed=true` + `berth.egress=proxy`
    /// container has its SSRF-filtering egress proxy bound on its isolated bridge gateway IP.
    /// Called on startup, route reconciliation, and heartbeat cycles so containers that finish
    /// starting after a host reboot or recover from `restarting` automatically self-heal.
    pub async fn reconcile_egress_proxies(&self) {
        let mut filters = HashMap::new();
        filters.insert(
            "label".to_string(),
            vec![
                "berth.managed=true".to_string(),
                "berth.egress=proxy".to_string(),
            ],
        );
        let Ok(containers) = self
            .docker
            .list_containers(Some(ListContainersOptions {
                all: false,
                filters,
                ..Default::default()
            }))
            .await
        else {
            return;
        };

        for c in containers {
            let Some(cid) = c.id else { continue };
            let gen_before = self.egress_lifecycle_gen.load(Ordering::SeqCst);
            let quick_name = c
                .names
                .as_ref()
                .and_then(|n| n.first())
                .map(|n| n.trim_start_matches('/').to_string());
            if let Some(ref qn) = quick_name {
                let already_active = self
                    .egress_proxies
                    .lock()
                    .map(|m| m.contains_key(qn))
                    .unwrap_or(false);
                let is_stopping = self
                    .stopping_containers
                    .lock()
                    .map(|s| s.contains_key(qn))
                    .unwrap_or(false);
                if already_active || is_stopping {
                    continue;
                }
            }
            let Ok(inspect) = self.docker.inspect_container(&cid, None).await else {
                continue;
            };
            if inspect.state.as_ref().and_then(|s| s.running) != Some(true) {
                continue;
            }
            let cname = inspect
                .name
                .as_deref()
                .map(|n| n.trim_start_matches('/').to_string())
                .unwrap_or_else(|| cid.clone());
            {
                let already_active = self
                    .egress_proxies
                    .lock()
                    .map(|m| m.contains_key(&cname))
                    .unwrap_or(false);
                let is_stopping = self
                    .stopping_containers
                    .lock()
                    .map(|s| s.contains_key(&cname))
                    .unwrap_or(false);
                if already_active
                    || is_stopping
                    || self.egress_lifecycle_gen.load(Ordering::SeqCst) != gen_before
                {
                    continue;
                }
            }
            let labels = inspect.config.as_ref().and_then(|cfg| cfg.labels.as_ref());
            if !is_berth_managed_labels(labels) {
                continue;
            }
            let Some(app_id) = labels.and_then(|l| l.get("berth.app_id")).cloned() else {
                continue;
            };
            let net = network_name(&app_id);
            let Ok(net_info) = self.docker.inspect_network::<String>(&net, None).await else {
                continue;
            };
            let Some(gw_ip) = extract_network_gateway(&net_info) else {
                continue;
            };
            let env_entries = inspect
                .config
                .as_ref()
                .and_then(|cfg| cfg.env.as_deref())
                .unwrap_or(&[]);
            let Some((bind_addr, token)) = parse_berth_proxy_env(env_entries, gw_ip) else {
                continue;
            };
            {
                let is_stopping = self
                    .stopping_containers
                    .lock()
                    .map(|s| s.contains_key(&cname))
                    .unwrap_or(false);
                if is_stopping || self.egress_lifecycle_gen.load(Ordering::SeqCst) != gen_before {
                    continue;
                }
            }
            match EgressProxyHandle::start_on(bind_addr, token).await {
                Ok(handle) => {
                    let still_running = self
                        .docker
                        .inspect_container(&cid, None)
                        .await
                        .ok()
                        .and_then(|info| info.state)
                        .and_then(|s| s.running)
                        == Some(true);
                    if !still_running {
                        drop(handle);
                        continue;
                    }
                    let inserted = try_insert_reconciled_proxy(
                        &self.stopping_containers,
                        &self.egress_proxies,
                        &self.egress_lifecycle_gen,
                        gen_before,
                        &cname,
                        app_id,
                        handle,
                    );
                    if inserted {
                        info!(
                            container = %cname,
                            bind_addr = %bind_addr,
                            "restored SSRF egress proxy for running container"
                        );
                    }
                }
                Err(err) => {
                    warn!(
                        container = %cname,
                        bind_addr = %bind_addr,
                        error = %err,
                        "failed to restore SSRF egress proxy for running container"
                    );
                }
            }
        }
    }

    fn active_app_ids(&self) -> HashSet<String> {
        self.in_flight_apps
            .lock()
            .map(|g| g.keys().cloned().collect())
            .unwrap_or_default()
    }

    pub fn is_accepting_deploys(&self) -> bool {
        self.accepting_deploys.load(Ordering::Relaxed)
    }

    pub fn set_accepting_deploys(&self, accepting: bool) {
        self.accepting_deploys.store(accepting, Ordering::Relaxed);
    }

    /// Applies Hub's persisted `accepting_deploys` flag on reconnect unless this node was
    /// explicitly started in local `--drain` mode.
    pub fn apply_hub_welcome_drain(&self, hub_accepting_deploys: bool) {
        if self.host_drained {
            self.accepting_deploys.store(false, Ordering::Relaxed);
        } else {
            self.accepting_deploys
                .store(hub_accepting_deploys, Ordering::Relaxed);
        }
    }

    fn lock_image_ref(&self, image_ref: &str) -> Arc<tokio::sync::Mutex<()>> {
        let mut map = self.pull_locks.lock().unwrap();
        map.retain(|_, v| v.strong_count() > 0);
        if let Some(existing) = map.get(image_ref).and_then(Weak::upgrade) {
            return existing;
        }
        let lock = Arc::new(tokio::sync::Mutex::new(()));
        map.insert(image_ref.to_string(), Arc::downgrade(&lock));
        lock
    }

    fn current_runtime(&self) -> String {
        self.effective_runtime
            .read()
            .map(|r| r.clone())
            .unwrap_or_else(|_| "runsc".to_string())
    }

    pub async fn probe_capabilities(&self) -> Result<(NodeCapabilities, Vec<ContainerMetric>)> {
        let info = self.docker.info().await?;
        let docker_version = info.server_version.unwrap_or_else(|| "unknown".into());
        let total_memory_mb = info.mem_total.unwrap_or(0).max(0) as u64 / (1024 * 1024);
        let cpu_cores = info.ncpu.unwrap_or(1).max(1) as u32;
        let os = normalize_oci_os(info.os_type.as_deref().unwrap_or(&self.node_os));
        let arch = normalize_oci_arch(info.architecture.as_deref().unwrap_or(&self.node_arch));
        let runtimes = info.runtimes.unwrap_or_default();
        let gvisor_available = is_runsc_usable(&runtimes);
        let runtime = {
            let mut guard = self.effective_runtime.write().unwrap();
            let next = if gvisor_available {
                "runsc".to_string()
            } else if self.config.allow_runc {
                "runc".to_string()
            } else {
                guard.clone()
            };
            if *guard != next {
                info!(
                    from = %*guard,
                    to = %next,
                    "detected Docker runtime change; updated active container runtime automatically"
                );
                *guard = next.clone();
            }
            next
        };
        let metrics = self.collect_managed_metrics().await;
        let used_memory_mb = metrics
            .iter()
            .map(|m| m.memory_usage_mb.max(0.0))
            .sum::<f64>()
            .round() as u64;
        let used_cpu_percent = (metrics
            .iter()
            .filter(|m| m.cpu_percent.is_finite())
            .map(|m| m.cpu_percent.max(0.0))
            .sum::<f64>()
            * 10.0)
            .round()
            / 10.0;

        let caps = NodeCapabilities {
            docker_version,
            configured_runtime: runtime.clone(),
            gvisor_available,
            runtime_enforced_sandbox: runtime == "runsc" && gvisor_available,
            total_memory_mb,
            used_memory_mb,
            cpu_cores,
            used_cpu_percent,
            os,
            arch,
            allowed_images: self.config.allowed_images.clone(),
            max_image_size_mb: self.config.max_image_size_mb,
            accepting_deploys: self.is_accepting_deploys(),
            host_drained: self.host_drained,
        };
        Ok((caps, metrics))
    }

    pub async fn collect_managed_metrics(&self) -> Vec<ContainerMetric> {
        let mut filters = HashMap::new();
        filters.insert("label".to_string(), vec!["berth.managed=true".to_string()]);
        let Ok(containers) = self
            .docker
            .list_containers(Some(ListContainersOptions {
                all: true,
                filters,
                ..Default::default()
            }))
            .await
        else {
            return Vec::new();
        };

        let docker = self.docker.clone();
        let collected = futures_util::stream::iter(containers)
            .map(|c| {
                let docker = docker.clone();
                async move {
                    let labels = c.labels.unwrap_or_default();
                    let app_name = labels.get("berth.app").cloned()?;
                    let release_id = labels.get("berth.release").cloned().unwrap_or_default();
                    let cid = c.id.unwrap_or_default();
                    if cid.is_empty() {
                        return None;
                    }
                    let mut state = c
                        .state
                        .unwrap_or_else(|| "unknown".into())
                        .to_ascii_lowercase();
                    let mut live_ip = None;
                    let mut memory_usage_mb = 0.0f64;
                    let mut cpu_sample: Option<(u64, u64, u64, u64, f64)> = None;

                    if let Ok(inspect) = docker.inspect_container(&cid, None).await {
                        if let Some(st) = inspect.state {
                            if st.oom_killed == Some(true) {
                                state = "oom_killed".into();
                            }
                        }
                        if let Some(ns) = inspect.network_settings.and_then(|n| n.networks) {
                            live_ip = ns
                                .into_values()
                                .find_map(|ep| ep.ip_address.filter(|ip| !ip.is_empty()));
                        }
                    }

                    if state == "running" {
                        let mut st_stream = docker.stats(
                            &cid,
                            Some(StatsOptions {
                                stream: false,
                                one_shot: true,
                            }),
                        );
                        if let Some(Ok(stat)) = st_stream.next().await {
                            let mem_used = stat.memory_stats.usage.unwrap_or(0) as f64;
                            memory_usage_mb = (mem_used / (1024.0 * 1024.0) * 10.0).round() / 10.0;

                            let cur_total = stat.cpu_stats.cpu_usage.total_usage;
                            let cur_sys = stat.cpu_stats.system_cpu_usage.unwrap_or(0);
                            let pre_total = stat.precpu_stats.cpu_usage.total_usage;
                            let pre_sys = stat.precpu_stats.system_cpu_usage.unwrap_or(0);
                            let online_cpus = stat.cpu_stats.online_cpus.unwrap_or(1).max(1) as f64;
                            cpu_sample =
                                Some((cur_total, cur_sys, pre_total, pre_sys, online_cpus));
                        }
                    }

                    Some((
                        cid,
                        app_name,
                        release_id,
                        state,
                        live_ip,
                        memory_usage_mb,
                        cpu_sample,
                    ))
                }
            })
            .buffer_unordered(8)
            .collect::<Vec<_>>()
            .await;

        let mut results = Vec::with_capacity(collected.len());
        {
            let mut samples_guard = self.cpu_samples.write().unwrap();
            let mut active_ids = HashSet::new();

            for item in collected.into_iter().flatten() {
                let (cid, app_name, release_id, state, live_ip, memory_usage_mb, cpu_sample) = item;
                let mut cpu_percent = 0.0f64;
                if let Some((cur_total, cur_sys, pre_total, pre_sys, online_cpus)) = cpu_sample {
                    active_ids.insert(cid.clone());
                    let prev = samples_guard.insert(cid, (cur_total, cur_sys));
                    let (cpu_delta, sys_delta) = if let Some((prev_total, prev_sys)) = prev {
                        (
                            cur_total.saturating_sub(prev_total),
                            cur_sys.saturating_sub(prev_sys),
                        )
                    } else if pre_sys > 0 {
                        (
                            cur_total.saturating_sub(pre_total),
                            cur_sys.saturating_sub(pre_sys),
                        )
                    } else {
                        (0, 0)
                    };
                    if sys_delta > 0 && cpu_delta > 0 {
                        cpu_percent =
                            ((cpu_delta as f64 / sys_delta as f64) * online_cpus * 100.0 * 10.0)
                                .round()
                                / 10.0;
                    }
                }
                // Self-heal in-memory routing table if Docker started or restarted a container with a new IP.
                if state == "running" {
                    if let Some(ref ip) = live_ip {
                        if self.routes.update_upstream_ip(&app_name, &release_id, ip) {
                            info!(app = %app_name, release = %release_id, new_ip = %ip, "updated route table after container IP change");
                        }
                    }
                }
                results.push(ContainerMetric {
                    app_name,
                    release_id,
                    state,
                    cpu_percent,
                    memory_usage_mb,
                    live_ip,
                });
            }
            samples_guard.retain(|cid, _| active_ids.contains(cid));
        }
        // Self-heal any running egress-enabled containers whose proxy wasn't bound yet
        // (e.g. host reboot startup race or container recovering from `restarting`).
        self.reconcile_egress_proxies().await;
        results
    }

    /// Inspects a container by name or ID and verifies `berth.managed == "true"`.
    /// Returns `Ok(Some(info))` if managed, `Ok(None)` on Docker 404, or `Err` (fail-closed)
    /// if the container exists without `berth.managed=true` or Docker inspection fails.
    async fn verify_managed_container(
        &self,
        target: &str,
    ) -> Result<Option<bollard::models::ContainerInspectResponse>> {
        match self.docker.inspect_container(target, None).await {
            Ok(info) => {
                let labels = info.config.as_ref().and_then(|c| c.labels.as_ref());
                if !is_berth_managed_labels(labels) {
                    return Err(anyhow!(
                        "Refusing operation on container '{target}': not managed by Berth (missing label berth.managed=true)."
                    ));
                }
                Ok(Some(info))
            }
            Err(bollard::errors::Error::DockerResponseServerError {
                status_code: 404, ..
            }) => Ok(None),
            Err(err) => Err(anyhow!("Failed to inspect container '{target}': {err}")),
        }
    }

    async fn remove_managed_network_checked(&self, net: &str) -> Result<ManagedRemoveOutcome> {
        match self.docker.inspect_network::<String>(net, None).await {
            Ok(info) => {
                if !is_berth_managed_labels(info.labels.as_ref()) {
                    warn!(
                        network = %net,
                        "refusing to remove unmanaged Docker network (missing label berth.managed=true)"
                    );
                    return Ok(ManagedRemoveOutcome::Unmanaged);
                }
            }
            Err(bollard::errors::Error::DockerResponseServerError {
                status_code: 404, ..
            }) => return Ok(ManagedRemoveOutcome::NotFound),
            Err(err) => return Err(anyhow!("Failed to inspect network '{net}': {err}")),
        }
        match self.docker.remove_network(net).await {
            Ok(()) => Ok(ManagedRemoveOutcome::Removed),
            Err(bollard::errors::Error::DockerResponseServerError {
                status_code: 404, ..
            }) => Ok(ManagedRemoveOutcome::NotFound),
            Err(err) => Err(anyhow!("Failed to remove managed network '{net}': {err}")),
        }
    }

    async fn remove_managed_volume_checked(&self, vol: &str) -> Result<ManagedRemoveOutcome> {
        remove_managed_volume_checked_on(&self.docker, vol, true).await
    }

    /// Reconcile saved routes against live Docker container IPs after daemon or host reboot.
    /// Containers that have not finished starting yet are retained with an empty `upstream_ip`
    /// so subsequent heartbeat discovery immediately restores routing once Docker assigns an IP.
    pub async fn reconcile_routes(&self, routes: Vec<RouteEntry>) {
        let mut resolved = Vec::with_capacity(routes.len());
        for mut entry in routes {
            if let Err(err) = validate_safe_app_name(&entry.app_name)
                .and_then(|_| validate_safe_id(&entry.app_id, "app_id"))
                .and_then(|_| validate_safe_id(&entry.release_id, "release_id"))
            {
                warn!(
                    app = %entry.app_name,
                    app_id = %entry.app_id,
                    release = %entry.release_id,
                    error = %err,
                    "ignoring route entry with invalid identifier during route reconciliation"
                );
                continue;
            }
            let cname = container_name(&entry.app_name, &entry.release_id);
            let live_ip = match self.verify_managed_container(&cname).await {
                Ok(Some(info)) => {
                    let running = info
                        .state
                        .as_ref()
                        .and_then(|st| st.running)
                        .unwrap_or(false);
                    if running {
                        let expected_net = network_name(&entry.app_id);
                        info.network_settings
                            .and_then(|ns| ns.networks)
                            .and_then(|nets| {
                                nets.into_iter()
                                    .find(|(name, _)| name == &expected_net)
                                    .map(|(_, ep)| ep)
                            })
                            .and_then(|ep| ep.ip_address)
                            .filter(|ip| !ip.is_empty())
                    } else {
                        None
                    }
                }
                Ok(None) => None,
                Err(err) => {
                    warn!(container = %cname, error = %err, "refusing to reconcile route for container");
                    None
                }
            };
            entry.upstream_ip = live_ip.unwrap_or_default();
            resolved.push(entry);
        }
        self.routes.replace_all(resolved);
        self.reconcile_egress_proxies().await;
    }

    /// Reaps orphaned `berth.managed=true` containers, zombie non-active release containers,
    /// orphaned networks, and orphaned `berth/<app>:*` image tags on reconnect, then purges
    /// any persistent `/data` volumes explicitly queued in `purge_volume_app_ids` while offline.
    /// Returns the list of app IDs whose persistent volumes were confirmed removed or already absent.
    pub async fn reconcile_orphans(
        &self,
        known_apps: &[KnownAppState],
        purge_volume_app_ids: &[String],
    ) -> Vec<String> {
        let known_by_id: HashMap<&str, &KnownAppState> =
            known_apps.iter().map(|a| (a.app_id.as_str(), a)).collect();
        let known_names: HashSet<&str> = known_apps.iter().map(|a| a.app_name.as_str()).collect();
        let mut filters = HashMap::new();
        filters.insert("label".to_string(), vec!["berth.managed=true".to_string()]);

        if let Ok(containers) = self
            .docker
            .list_containers(Some(ListContainersOptions {
                all: true,
                filters: filters.clone(),
                ..Default::default()
            }))
            .await
        {
            for c in containers {
                let labels = c.labels.unwrap_or_default();
                if !is_berth_managed_labels(Some(&labels)) {
                    continue;
                }
                let Some(app_id) = labels.get("berth.app_id") else {
                    continue;
                };
                let Some(cid) = c.id else {
                    continue;
                };
                let app_name = labels.get("berth.app").map(String::as_str).unwrap_or("?");
                let rel = labels.get("berth.release").map(String::as_str);
                let cname = c
                    .names
                    .as_ref()
                    .and_then(|n| n.first())
                    .map(|n| n.trim_start_matches('/').to_string());

                match known_by_id.get(app_id.as_str()) {
                    None => {
                        warn!(app = %app_name, app_id = %app_id, container = %cid, "removing orphaned managed container");
                        let _stopping = cname
                            .as_ref()
                            .map(|n| StoppingGuard::single(&self.stopping_containers, n.clone()));
                        let _ = self
                            .docker
                            .stop_container(&cid, Some(StopContainerOptions { t: 10 }))
                            .await;
                        let _ = self
                            .docker
                            .remove_container(
                                &cid,
                                Some(RemoveContainerOptions {
                                    force: true,
                                    v: true,
                                    ..Default::default()
                                }),
                            )
                            .await;
                        if let Some(ref name) = cname {
                            self.drop_egress_proxy(name);
                        }
                    }
                    Some(known) => {
                        if known.active_release_id.as_deref() != rel {
                            warn!(
                                app = %app_name,
                                app_id = %app_id,
                                release = ?rel,
                                active_release = ?known.active_release_id,
                                container = %cid,
                                "removing zombie non-active release container"
                            );
                            let _stopping = cname.as_ref().map(|n| {
                                StoppingGuard::single(&self.stopping_containers, n.clone())
                            });
                            let _ = self
                                .docker
                                .stop_container(&cid, Some(StopContainerOptions { t: 10 }))
                                .await;
                            let _ = self
                                .docker
                                .remove_container(
                                    &cid,
                                    Some(RemoveContainerOptions {
                                        force: true,
                                        v: true,
                                        ..Default::default()
                                    }),
                                )
                                .await;
                            if let Some(ref name) = cname {
                                self.drop_egress_proxy(name);
                            }
                        } else if !known.running {
                            let st = c.state.as_deref().unwrap_or("").to_ascii_lowercase();
                            if st == "running" || st == "restarting" {
                                warn!(
                                    app = %app_name,
                                    app_id = %app_id,
                                    container = %cid,
                                    "stopping container for app marked stopped in hub"
                                );
                                let _stopping = cname.as_ref().map(|n| {
                                    StoppingGuard::single(&self.stopping_containers, n.clone())
                                });
                                let _ = self
                                    .docker
                                    .stop_container(&cid, Some(StopContainerOptions { t: 10 }))
                                    .await;
                                if let Some(ref name) = cname {
                                    self.drop_egress_proxy(name);
                                }
                            }
                        }
                    }
                }
            }
        }

        if let Ok(networks) = self
            .docker
            .list_networks(Some(ListNetworksOptions { filters }))
            .await
        {
            for net in networks {
                let labels = net.labels.unwrap_or_default();
                if !is_berth_managed_labels(Some(&labels)) {
                    continue;
                }
                let Some(app_id) = labels.get("berth.app_id") else {
                    continue;
                };
                if known_by_id.contains_key(app_id.as_str()) {
                    continue;
                }
                if let Some(net_id) = net.id {
                    let _ = self.remove_managed_network_checked(&net_id).await;
                }
            }
        }

        // Prune orphaned `berth/<app>:*` image tags for apps deleted while this node was offline.
        let mut img_filters = HashMap::new();
        img_filters.insert("reference".to_string(), vec!["berth/*".to_string()]);
        if let Ok(images) = self
            .docker
            .list_images(Some(ListImagesOptions {
                filters: img_filters,
                ..Default::default()
            }))
            .await
        {
            for img in images {
                for tag in img.repo_tags {
                    if let Some(rest) = tag.strip_prefix("berth/") {
                        if let Some((app_name, _)) = rest.split_once(':') {
                            if !known_names.contains(app_name)
                                && validate_managed_image_tag(app_name, &tag).is_ok()
                            {
                                warn!(tag = %tag, "removing orphaned release image tag");
                                let _ = self.remove_image_quiet(&tag).await;
                            }
                        }
                    }
                }
            }
        }

        let mut purged_app_ids = Vec::new();
        let mut seen_purges = HashSet::new();
        for app_id in purge_volume_app_ids {
            if let Err(err) = validate_safe_id(app_id, "purge_volume_app_id") {
                warn!(
                    app_id = %app_id,
                    error = %err,
                    "refusing invalid app_id in purge_volume_app_ids"
                );
                continue;
            }
            if !seen_purges.insert(app_id.as_str()) {
                continue;
            }
            if known_by_id.contains_key(app_id.as_str()) {
                warn!(
                    app_id = %app_id,
                    "skipping deferred volume purge for app still present in known_apps"
                );
                continue;
            }
            let vol = volume_name(app_id);
            match self.remove_managed_volume_checked(&vol).await {
                Ok(ManagedRemoveOutcome::Removed) => {
                    info!(app_id = %app_id, volume = %vol, "purged deferred persistent volume");
                    purged_app_ids.push(app_id.clone());
                }
                Ok(ManagedRemoveOutcome::NotFound) => {
                    purged_app_ids.push(app_id.clone());
                }
                Ok(ManagedRemoveOutcome::Unmanaged) => {}
                Err(err) => {
                    warn!(
                        app_id = %app_id,
                        volume = %vol,
                        error = %err,
                        "failed to purge deferred persistent volume; will retry on next reconnect"
                    );
                }
            }
        }
        purged_app_ids
    }

    pub async fn execute_cancellable(
        &self,
        cmd: NodeCommand,
        log_tx: mpsc::UnboundedSender<String>,
        cancel_rx: watch::Receiver<bool>,
    ) -> NodeCommandResult {
        match self.execute_inner(cmd, log_tx, cancel_rx).await {
            Ok(res) => res,
            Err(err) => NodeCommandResult::Error {
                message: format!("{err:#}"),
            },
        }
    }

    async fn execute_inner(
        &self,
        cmd: NodeCommand,
        log_tx: mpsc::UnboundedSender<String>,
        mut cancel_rx: watch::Receiver<bool>,
    ) -> Result<NodeCommandResult> {
        match cmd {
            NodeCommand::Deploy {
                spec,
                image,
                previous_release_id,
                previous_image_tag,
                keep_releases,
                known_image_tags,
            } => {
                check_accepting_deploys(self.is_accepting_deploys())?;
                validate_container_spec_bounds(&spec)?;
                if let Some(prev) = previous_release_id.as_deref() {
                    validate_safe_id(prev, "previous_release_id")?;
                }
                validate_managed_image_tag(
                    &spec.app_name,
                    &image_tag(&spec.app_name, &spec.release_id),
                )?;
                let _in_flight = ActiveAppGuard::enter(&self.in_flight_apps, &spec.app_id);
                let tag = self
                    .prepare_image(&spec, &image, &log_tx, &mut cancel_rx)
                    .await?;
                let res = self
                    .activate_container(
                        &spec,
                        &tag,
                        previous_release_id.as_deref(),
                        &log_tx,
                        &mut cancel_rx,
                    )
                    .await;
                match res {
                    Err(err) => {
                        let _ = self.remove_image_quiet(&tag).await;
                        Err(err)
                    }
                    Ok(NodeCommandResult::Deployed {
                        image_tag,
                        container_ip,
                        health_ms,
                        ..
                    }) => {
                        let pruned_image_tags = self
                            .prune_old_images(
                                &spec.app_name,
                                &tag,
                                previous_image_tag.as_deref(),
                                &known_image_tags,
                                keep_releases,
                            )
                            .await;
                        Ok(NodeCommandResult::Deployed {
                            image_tag,
                            container_ip,
                            health_ms,
                            pruned_image_tags,
                        })
                    }
                    Ok(other) => Ok(other),
                }
            }
            NodeCommand::ActivateRelease {
                spec,
                source_image,
                image_tag,
                previous_release_id,
            } => {
                // Fail closed: validate all Hub-supplied spec fields, identifiers, and managed
                // image tag before touching Docker Engine, and always verify `source_image`
                // against current --allowed-images policy (pushed `berth://` releases remain
                // allowed even in local-push-only mode).
                validate_container_spec_bounds(&spec)?;
                if let Some(prev) = previous_release_id.as_deref() {
                    validate_safe_id(prev, "previous_release_id")?;
                }
                validate_managed_image_tag(&spec.app_name, &image_tag)?;
                check_deploy_image_allowed(&self.config.allowed_images, &source_image)?;
                let _in_flight = ActiveAppGuard::enter(&self.in_flight_apps, &spec.app_id);
                match self.docker.inspect_image(&image_tag).await {
                    Ok(_) => {}
                    Err(bollard::errors::Error::DockerResponseServerError {
                        status_code: 404,
                        ..
                    }) => {
                        return Ok(NodeCommandResult::ImageNotFound {
                            message: format!(
                                "Local release image '{image_tag}' is no longer cached on this server. Redeploy '{source_image}' instead."
                            ),
                        });
                    }
                    Err(err) => {
                        return Err(anyhow!(
                            "Failed to inspect release image '{image_tag}': {err}"
                        ));
                    }
                }
                self.activate_container(
                    &spec,
                    &image_tag,
                    previous_release_id.as_deref(),
                    &log_tx,
                    &mut cancel_rx,
                )
                .await
            }
            NodeCommand::Stop {
                app_id,
                app_name,
                release_id,
            } => {
                validate_safe_id(&app_id, "app_id")?;
                validate_safe_app_name(&app_name)?;
                if let Some(ref rel) = release_id {
                    validate_safe_id(rel, "release_id")?;
                }
                if let Some(rel) = release_id {
                    let cname = container_name(&app_name, &rel);
                    let _stopping = StoppingGuard::single(&self.stopping_containers, cname.clone());
                    if self.verify_managed_container(&cname).await?.is_some() {
                        self.docker
                            .stop_container(&cname, Some(StopContainerOptions { t: 15 }))
                            .await
                            .context("Failed to stop application container")?;
                    }
                    self.drop_egress_proxy(&cname);
                } else {
                    let cids = self.list_app_container_ids(&app_id).await;
                    let mut stopping_guards = Vec::new();
                    for cid in &cids {
                        if let Some(info) = self.verify_managed_container(cid).await? {
                            let cname = info
                                .name
                                .as_deref()
                                .map(|n| n.trim_start_matches('/').to_string());
                            if let Some(ref n) = cname {
                                stopping_guards.push(StoppingGuard::single(
                                    &self.stopping_containers,
                                    n.clone(),
                                ));
                            }
                            let _ = self
                                .docker
                                .stop_container(cid, Some(StopContainerOptions { t: 15 }))
                                .await;
                            if let Some(ref n) = cname {
                                self.drop_egress_proxy(n);
                            }
                        }
                    }
                    self.drop_app_egress_proxies(&app_id);
                    drop(stopping_guards);
                }
                self.routes.remove_app(&app_name);
                Ok(NodeCommandResult::Stopped)
            }
            NodeCommand::CleanupRelease {
                app_id,
                app_name,
                release_id,
                image_tag,
            } => {
                // Fail closed: validate all Hub-supplied identifiers & managed image tag before touching Docker.
                validate_safe_id(&app_id, "app_id")?;
                validate_safe_app_name(&app_name)?;
                validate_safe_id(&release_id, "release_id")?;
                let managed_image_tag = validate_cleanup_release_image_tag(&app_name, &image_tag)?;
                let cname = container_name(&app_name, &release_id);
                let _stopping = StoppingGuard::single(&self.stopping_containers, cname.clone());
                if self.verify_managed_container(&cname).await?.is_some() {
                    let _ = self
                        .docker
                        .stop_container(&cname, Some(StopContainerOptions { t: 10 }))
                        .await;
                    let _ = self
                        .docker
                        .remove_container(
                            &cname,
                            Some(RemoveContainerOptions {
                                force: true,
                                v: true,
                                ..Default::default()
                            }),
                        )
                        .await;
                    self.drop_egress_proxy(&cname);
                } else {
                    self.drop_egress_proxy(&cname);
                }
                if let Some(tag) = managed_image_tag {
                    let _ = self.remove_image_quiet(tag).await;
                }
                if self
                    .routes
                    .lookup_by_app(&app_name)
                    .is_some_and(|r| r.release_id == release_id)
                {
                    self.routes.remove_app(&app_name);
                }
                let net = network_name(&app_id);
                if let Ok(ManagedRemoveOutcome::Unmanaged) =
                    self.remove_managed_network_checked(&net).await
                {
                    return Err(anyhow!(
                        "Refusing to remove network '{net}': not managed by Berth (missing label berth.managed=true)."
                    ));
                }
                Ok(NodeCommandResult::Stopped)
            }
            NodeCommand::Remove {
                app_id,
                app_name,
                release_ids,
                image_tags,
                purge_data,
            } => {
                validate_safe_id(&app_id, "app_id")?;
                validate_safe_app_name(&app_name)?;
                for rel in &release_ids {
                    validate_safe_id(rel, "release_id")?;
                }
                // Stop and remove every container carrying berth.managed=true + berth.app_id=<app_id>,
                // plus explicit release names (all individually verified as berth.managed=true).
                let mut targets: HashSet<String> = self
                    .list_app_container_ids(&app_id)
                    .await
                    .into_iter()
                    .collect();
                for rel in &release_ids {
                    targets.insert(container_name(&app_name, rel));
                }
                let mut stopping_guards = Vec::new();
                for target in targets {
                    if let Some(info) = self.verify_managed_container(&target).await? {
                        let cname = info
                            .name
                            .as_deref()
                            .map(|n| n.trim_start_matches('/').to_string());
                        if let Some(ref n) = cname {
                            stopping_guards
                                .push(StoppingGuard::single(&self.stopping_containers, n.clone()));
                        }
                        let _ = self
                            .docker
                            .stop_container(&target, Some(StopContainerOptions { t: 10 }))
                            .await;
                        self.docker
                            .remove_container(
                                &target,
                                Some(RemoveContainerOptions {
                                    force: true,
                                    v: true,
                                    ..Default::default()
                                }),
                            )
                            .await
                            .context("Failed to remove application container")?;
                        if let Some(ref n) = cname {
                            self.drop_egress_proxy(n);
                        }
                    }
                }

                // Discover any local `berth/<app_name>:*` tags left by aborted/revoked deploys,
                // and strictly filter all image removal targets to validated `berth/<app_name>:*` tags.
                let mut discovered_repo_tags = Vec::new();
                let mut img_filters = HashMap::new();
                img_filters.insert("reference".to_string(), vec![format!("berth/{app_name}:*")]);
                if let Ok(images) = self
                    .docker
                    .list_images(Some(ListImagesOptions {
                        filters: img_filters,
                        ..Default::default()
                    }))
                    .await
                {
                    for img in images {
                        discovered_repo_tags.extend(img.repo_tags);
                    }
                }
                for tag in collect_managed_remove_image_tags(
                    &app_name,
                    &image_tags,
                    &release_ids,
                    &discovered_repo_tags,
                ) {
                    let _ = self.remove_image_quiet(&tag).await;
                }

                self.drop_app_egress_proxies(&app_id);
                drop(stopping_guards);
                self.routes.remove_app(&app_name);
                let net = network_name(&app_id);
                if let Ok(ManagedRemoveOutcome::Unmanaged) =
                    self.remove_managed_network_checked(&net).await
                {
                    return Err(anyhow!(
                        "Refusing to remove network '{net}': not managed by Berth (missing label berth.managed=true)."
                    ));
                }
                if purge_data {
                    let vol = volume_name(&app_id);
                    match self.remove_managed_volume_checked(&vol).await {
                        Ok(ManagedRemoveOutcome::Removed | ManagedRemoveOutcome::NotFound) => {}
                        Ok(ManagedRemoveOutcome::Unmanaged) => {
                            return Err(anyhow!(
                                "Refusing to remove volume '{vol}': not managed by Berth (missing label berth.managed=true)."
                            ));
                        }
                        Err(err) => {
                            warn!(
                                volume = %vol,
                                error = %err,
                                "failed to remove managed app volume during Remove"
                            );
                        }
                    }
                }
                Ok(NodeCommandResult::Removed)
            }
            NodeCommand::Logs {
                app_name,
                release_id,
                tail,
                follow,
            } => {
                validate_safe_app_name(&app_name)?;
                validate_safe_id(&release_id, "release_id")?;
                let cname = container_name(&app_name, &release_id);
                if self.verify_managed_container(&cname).await?.is_none() {
                    return Err(anyhow!("Container '{cname}' not found."));
                }
                let mut stream = self.docker.logs::<String>(
                    &cname,
                    Some(LogsOptions {
                        stdout: true,
                        stderr: true,
                        follow,
                        tail: tail.to_string(),
                        ..Default::default()
                    }),
                );
                loop {
                    if *cancel_rx.borrow() {
                        return Ok(NodeCommandResult::LogsComplete);
                    }
                    let next_item = tokio::select! {
                        biased;
                        _ = cancel_rx.changed() => {
                            if *cancel_rx.borrow() {
                                return Ok(NodeCommandResult::LogsComplete);
                            }
                            continue;
                        }
                        item = stream.next() => item,
                    };
                    let Some(item) = next_item else {
                        break;
                    };
                    match item {
                        Ok(out) => {
                            let text = out.to_string();
                            for line in text.lines() {
                                if log_tx
                                    .send(truncate_log_line(line, MAX_LOG_LINE_BYTES))
                                    .is_err()
                                {
                                    return Ok(NodeCommandResult::LogsComplete);
                                }
                            }
                        }
                        Err(e) => {
                            return Err(anyhow!("Failed to stream container logs: {e}"));
                        }
                    }
                }
                Ok(NodeCommandResult::LogsComplete)
            }
            NodeCommand::SetAcceptingDeploys { accepting } => {
                if accepting && self.host_drained {
                    return Err(anyhow!(
                        "Server was started with --drain; restart berth-node without --drain to resume deployments."
                    ));
                }
                self.set_accepting_deploys(accepting);
                info!(
                    accepting_deploys = accepting,
                    "updated server drain mode via Hub"
                );
                Ok(NodeCommandResult::DrainUpdated {
                    accepting_deploys: self.is_accepting_deploys(),
                })
            }
            NodeCommand::ListOrphanVolumes { known_app_ids } => {
                let mut known: HashSet<String> = known_app_ids.into_iter().collect();
                known.extend(self.active_app_ids());
                let volumes = collect_orphan_managed_volumes(&self.docker, &known, true).await?;
                Ok(NodeCommandResult::OrphanVolumes { volumes })
            }
            NodeCommand::PruneOrphanVolumes {
                known_app_ids,
                volume_names,
                all,
            } => {
                // Serialize orphan volume pruning against concurrent volume/container creation in activate_container.
                let _vol_write = self.volume_op_lock.write().await;
                let mut known: HashSet<String> = known_app_ids.into_iter().collect();
                known.extend(self.active_app_ids());
                let (removed, failed) =
                    prune_orphan_managed_volumes(&self.docker, &known, &volume_names, all).await?;
                info!(
                    removed = removed.len(),
                    failed = failed.len(),
                    "pruned orphaned Berth volumes"
                );
                Ok(NodeCommandResult::PrunedVolumes { removed, failed })
            }
        }
    }

    async fn list_app_container_ids(&self, app_id: &str) -> Vec<String> {
        if validate_safe_id(app_id, "app_id").is_err() {
            return Vec::new();
        }
        let mut filters = HashMap::new();
        filters.insert(
            "label".to_string(),
            vec![
                "berth.managed=true".to_string(),
                format!("berth.app_id={app_id}"),
            ],
        );
        match self
            .docker
            .list_containers(Some(ListContainersOptions {
                all: true,
                filters,
                ..Default::default()
            }))
            .await
        {
            Ok(list) => list
                .into_iter()
                .filter(|c| is_berth_managed_labels(c.labels.as_ref()))
                .filter_map(|c| c.id)
                .collect(),
            Err(_) => Vec::new(),
        }
    }

    async fn prepare_image(
        &self,
        spec: &ContainerSpec,
        image: &str,
        log_tx: &mpsc::UnboundedSender<String>,
        cancel_rx: &mut watch::Receiver<bool>,
    ) -> Result<String> {
        if *cancel_rx.borrow() {
            return Err(anyhow!("Deployment cancelled"));
        }
        match check_deploy_image_allowed(&self.config.allowed_images, image)? {
            ImageRefKind::BerthLocal(berth_ref) => {
                self.prepare_berth_image(spec, &berth_ref, log_tx, cancel_rx)
                    .await
            }
            ImageRefKind::Remote(policy) => {
                let valid_ref = policy.parsed.canonical_ref.clone();
                let ref_lock = self.lock_image_ref(&valid_ref);
                let _ref_guard = tokio::select! {
                    biased;
                    _ = wait_cancelled(cancel_rx) => {
                        return Err(anyhow!("Deployment cancelled while waiting for image lock"));
                    }
                    guard = ref_lock.lock_owned() => guard,
                };
                let _permit = tokio::select! {
                    biased;
                    _ = wait_cancelled(cancel_rx) => {
                        return Err(anyhow!("Deployment cancelled while waiting for image pull slot"));
                    }
                    permit = self.pull_slots.clone().acquire_owned() => {
                        permit.context("Image pull semaphore closed")?
                    }
                };

                if *cancel_rx.borrow() {
                    return Err(anyhow!("Deployment cancelled"));
                }

                // For wildcard-permitted public registries, verify DNS resolves strictly to public IPs
                // immediately before invoking dockerd to block trivial DNS-to-internal-IP SSRF.
                if !policy.matched_explicit_rule {
                    let port = policy.parsed.registry_port.unwrap_or(443);
                    verify_public_registry_dns(&policy.parsed.registry_host, port, cancel_rx)
                        .await?;
                }

                let _ = log_tx.send(format!("==> Pulling OCI image {valid_ref} ..."));
                let max_bytes = self.config.max_image_size_mb.saturating_mul(1024 * 1024);
                let pull_outcome = self
                    .pull_docker_image_stream(&valid_ref, max_bytes, log_tx, cancel_rx)
                    .await;
                if let Err(err) = pull_outcome {
                    let _ = self
                        .docker
                        .remove_image(
                            &valid_ref,
                            Some(RemoveImageOptions {
                                force: false,
                                noprune: false,
                            }),
                            None,
                        )
                        .await;
                    return Err(err);
                }
                self.finalize_pulled_image(&valid_ref, spec, max_bytes)
                    .await
            }
        }
    }

    async fn prepare_berth_image(
        &self,
        spec: &ContainerSpec,
        berth_ref: &BerthImageRef,
        log_tx: &mpsc::UnboundedSender<String>,
        cancel_rx: &mut watch::Receiver<bool>,
    ) -> Result<String> {
        let hub_client = self.hub_client.as_ref().ok_or_else(|| {
            anyhow!("berth-node is not configured with a Hub HTTP URL for berth:// image imports")
        })?;

        let ref_lock = self.lock_image_ref(&berth_ref.canonical_ref);
        let _ref_guard = tokio::select! {
            biased;
            _ = wait_cancelled(cancel_rx) => {
                return Err(anyhow!("Deployment cancelled while waiting for image lock"));
            }
            guard = ref_lock.lock_owned() => guard,
        };
        let _permit = tokio::select! {
            biased;
            _ = wait_cancelled(cancel_rx) => {
                return Err(anyhow!("Deployment cancelled while waiting for image pull slot"));
            }
            permit = self.pull_slots.clone().acquire_owned() => {
                permit.context("Image pull semaphore closed")?
            }
        };

        if *cancel_rx.borrow() {
            return Err(anyhow!("Deployment cancelled"));
        }

        let manifest = hub_client
            .fetch_manifest(&berth_ref.digest, cancel_rx)
            .await?;

        let manifest_os = normalize_oci_os(&manifest.os);
        let manifest_arch = normalize_oci_arch(&manifest.arch);
        if manifest_os != self.node_os || manifest_arch != self.node_arch {
            return Err(anyhow!(
                "Berth image '{}' is {manifest_os}/{manifest_arch}, but this server is {}/{}. Rebuild with: docker build --platform {}/{} ...",
                berth_ref.canonical_ref,
                self.node_os,
                self.node_arch,
                self.node_os,
                self.node_arch
            ));
        }

        let max_bytes = self.config.max_image_size_mb.saturating_mul(1024 * 1024);
        if max_bytes > 0 && manifest.uncompressed_size_bytes > max_bytes {
            let size_mb = manifest.uncompressed_size_bytes / (1024 * 1024);
            return Err(anyhow!(
                "Berth image '{}' uncompressed size ({size_mb} MiB) exceeds node limit ({} MiB).",
                berth_ref.canonical_ref,
                self.config.max_image_size_mb
            ));
        }
        if manifest.layers.is_empty() {
            return Err(anyhow!(
                "Berth image '{}' manifest contains no layers.",
                berth_ref.canonical_ref
            ));
        }

        validate_sha256_digest(&manifest.config_digest).map_err(|e| {
            anyhow!(
                "Invalid Berth image manifest config_digest '{}': {e}",
                manifest.config_digest
            )
        })?;

        // Fast-path: if Docker Engine already has this exact image config ID locally AND it is
        // already tagged under Berth's `berth/` namespace, skip proxy/downloads. Never reuse an
        // unmanaged non-Berth host image or mismatched image ID by digest alone — fall through to
        // `LoopbackOciProxy` so the Hub must still serve and verify every layer blob.
        if let Ok(inspect) = self.docker.inspect_image(&manifest.config_digest).await {
            if can_reuse_local_berth_image_cache(
                &manifest.config_digest,
                inspect.id.as_deref(),
                inspect.repo_tags.as_deref(),
            ) {
                let size_bytes = inspect.size.unwrap_or(0).max(0) as u64;
                if max_bytes > 0 && size_bytes > max_bytes {
                    let size_mb = size_bytes / (1024 * 1024);
                    return Err(anyhow!(
                        "Cached Berth image size ({size_mb} MiB) exceeds node limit ({} MiB).",
                        self.config.max_image_size_mb
                    ));
                }
                let _ = log_tx.send(format!(
                    "==> Importing Berth image {} (already present in local Docker cache)",
                    berth_ref.canonical_ref
                ));
                let target_tag = image_tag(&spec.app_name, &spec.release_id);
                self.docker
                    .tag_image(
                        &manifest.config_digest,
                        Some(bollard::image::TagImageOptions {
                            repo: format!("berth/{}", spec.app_name),
                            tag: spec.release_id.clone(),
                        }),
                    )
                    .await
                    .context("Failed to tag locally cached Berth image")?;
                return Ok(target_tag);
            }
            warn!(
                config_digest = %manifest.config_digest,
                "local image matching config digest failed Berth cache verification (missing exact ID match or berth/ repo tag); pulling via verified loopback OCI proxy"
            );
        }

        let _ = log_tx.send(format!(
            "==> Importing Berth image {} ...",
            berth_ref.canonical_ref
        ));

        let proxy = LoopbackOciProxy::start(&manifest, hub_client.clone(), max_bytes).await?;
        let pull_ref = proxy.pull_ref();

        let pull_outcome = self
            .pull_docker_image_stream(&pull_ref, max_bytes, log_tx, cancel_rx)
            .await;
        let proxy_err = proxy.last_error();
        proxy.shutdown().await;

        if let Err(err) = pull_outcome {
            let _ = self
                .docker
                .remove_image(
                    &pull_ref,
                    Some(RemoveImageOptions {
                        force: false,
                        noprune: false,
                    }),
                    None,
                )
                .await;
            if let Some(detail) = proxy_err {
                return Err(anyhow!("{err:#} ({detail})"));
            }
            return Err(err);
        }

        self.finalize_pulled_image(&pull_ref, spec, max_bytes).await
    }

    async fn pull_docker_image_stream(
        &self,
        pull_ref: &str,
        max_bytes: u64,
        log_tx: &mpsc::UnboundedSender<String>,
        cancel_rx: &mut watch::Receiver<bool>,
    ) -> Result<()> {
        let deadline = Instant::now() + Duration::from_secs(PULL_TIMEOUT_SECS);
        let mut stream = self.docker.create_image(
            Some(CreateImageOptions {
                from_image: pull_ref,
                ..Default::default()
            }),
            None,
            None,
        );
        let mut layer_totals: HashMap<String, u64> = HashMap::new();
        loop {
            let next_item = tokio::select! {
                biased;
                _ = wait_cancelled(cancel_rx) => {
                    return Err(anyhow!("Deployment cancelled during OCI image pull"));
                }
                res = tokio::time::timeout_at(deadline.into(), stream.next()) => {
                    res.context("OCI image pull timed out")?
                }
            };
            let Some(item) = next_item else {
                break;
            };
            let info = item.context("Failed to pull OCI image")?;
            if let Some(err) = info.error {
                return Err(anyhow!("Image pull error: {err}"));
            }
            if max_bytes > 0 {
                if let (Some(id), Some(total)) = (
                    info.id.as_ref(),
                    info.progress_detail.as_ref().and_then(|d| d.total),
                ) {
                    if total > 0 {
                        let t = total as u64;
                        layer_totals
                            .entry(id.clone())
                            .and_modify(|v| *v = (*v).max(t))
                            .or_insert(t);
                        let est_total: u64 = layer_totals
                            .values()
                            .copied()
                            .fold(0u64, u64::saturating_add);
                        if est_total > max_bytes {
                            let est_mb = est_total / (1024 * 1024);
                            return Err(anyhow!(
                                "OCI image layer download size ({est_mb} MiB) exceeds node limit ({} MiB); pull aborted.",
                                self.config.max_image_size_mb
                            ));
                        }
                    }
                }
            }
            if let Some(status) = info.status {
                let id_prefix = info.id.map(|i| format!("{i}: ")).unwrap_or_default();
                let _ = log_tx.send(truncate_log_line(
                    &format!("    {id_prefix}{status}"),
                    MAX_LOG_LINE_BYTES,
                ));
            }
        }
        Ok(())
    }

    async fn finalize_pulled_image(
        &self,
        pull_ref: &str,
        spec: &ContainerSpec,
        max_bytes: u64,
    ) -> Result<String> {
        let target_tag = image_tag(&spec.app_name, &spec.release_id);

        // Authoritative uncompressed image size check before tagging the release.
        if max_bytes > 0 {
            let inspect = self
                .docker
                .inspect_image(pull_ref)
                .await
                .context("Failed to inspect pulled OCI image")?;
            let size_bytes = inspect.size.unwrap_or(0).max(0) as u64;
            if size_bytes > max_bytes {
                let _ = self
                    .docker
                    .remove_image(
                        pull_ref,
                        Some(RemoveImageOptions {
                            force: false,
                            noprune: false,
                        }),
                        None,
                    )
                    .await;
                let size_mb = size_bytes / (1024 * 1024);
                return Err(anyhow!(
                    "Pulled OCI image size ({size_mb} MiB) exceeds node limit ({} MiB).",
                    self.config.max_image_size_mb
                ));
            }
        }

        let tag_res = self
            .docker
            .tag_image(
                pull_ref,
                Some(bollard::image::TagImageOptions {
                    repo: format!("berth/{}", spec.app_name),
                    tag: spec.release_id.clone(),
                }),
            )
            .await;

        // Always untag the upstream or ephemeral loopback source reference after pulling
        // so layer reclamation is controlled exclusively by Berth's `berth/<app>:<release>` lifecycle.
        let _ = self
            .docker
            .remove_image(
                pull_ref,
                Some(RemoveImageOptions {
                    force: false,
                    noprune: false,
                }),
                None,
            )
            .await;

        tag_res.context("Failed to tag pulled image")?;
        Ok(target_tag)
    }

    /// Ensures the per-app `internal: true` isolated Docker bridge exists and returns
    /// `(network_name, bridge_gateway_ip)`. Every Berth container unconditionally runs on an
    /// `internal: true` bridge (zero raw NAT, zero host firewall pollution).
    async fn ensure_network(
        &self,
        app_id: &str,
        app_name: &str,
    ) -> Result<(String, Option<IpAddr>)> {
        validate_safe_id(app_id, "app_id")?;
        validate_safe_app_name(app_name)?;
        let net = network_name(app_id);
        match self.docker.inspect_network::<String>(&net, None).await {
            Ok(info) => {
                if !is_berth_managed_labels(info.labels.as_ref()) {
                    return Err(anyhow!(
                        "Refusing to attach app to existing unmanaged Docker network '{net}' (missing label berth.managed=true)."
                    ));
                }
                if info.internal != Some(true) {
                    return Err(anyhow!(
                        "Refusing to attach app to non-internal Docker network '{net}'."
                    ));
                }
                return Ok((net, extract_network_gateway(&info)));
            }
            Err(bollard::errors::Error::DockerResponseServerError {
                status_code: 404, ..
            }) => {}
            Err(err) => {
                return Err(anyhow!("Failed to inspect per-app network '{net}': {err}"));
            }
        }
        let mut labels = HashMap::new();
        labels.insert("berth.managed".to_string(), "true".to_string());
        labels.insert("berth.app_id".to_string(), app_id.to_string());
        labels.insert("berth.app".to_string(), app_name.to_string());

        self.docker
            .create_network(CreateNetworkOptions {
                name: net.clone(),
                driver: "bridge".to_string(),
                internal: true,
                labels,
                ..Default::default()
            })
            .await
            .context("Failed to create isolated per-app network")?;
        let gateway = self
            .docker
            .inspect_network::<String>(&net, None)
            .await
            .ok()
            .and_then(|info| extract_network_gateway(&info));
        Ok((net, gateway))
    }

    async fn ensure_volume(&self, app_id: &str, app_name: &str) -> Result<String> {
        validate_safe_id(app_id, "app_id")?;
        validate_safe_app_name(app_name)?;
        let vol = volume_name(app_id);
        match self.docker.inspect_volume(&vol).await {
            Ok(info) => {
                if !is_berth_managed_labels(Some(&info.labels)) {
                    return Err(anyhow!(
                        "Refusing to mount existing unmanaged Docker volume '{vol}' (missing label berth.managed=true)."
                    ));
                }
                return Ok(vol);
            }
            Err(bollard::errors::Error::DockerResponseServerError {
                status_code: 404, ..
            }) => {}
            Err(err) => {
                return Err(anyhow!("Failed to inspect per-app volume '{vol}': {err}"));
            }
        }
        let mut labels = HashMap::new();
        labels.insert("berth.managed".to_string(), "true".to_string());
        labels.insert("berth.app_id".to_string(), app_id.to_string());
        labels.insert("berth.app".to_string(), app_name.to_string());

        self.docker
            .create_volume(CreateVolumeOptions {
                name: vol.clone(),
                labels,
                ..Default::default()
            })
            .await
            .context("Failed to create per-app persistent volume")?;
        Ok(vol)
    }

    async fn cleanup_candidate_container(&self, cname: &str, net: &str) {
        let _stopping = StoppingGuard::single(&self.stopping_containers, cname.to_string());
        if let Ok(Some(_)) = self.verify_managed_container(cname).await {
            let _ = self
                .docker
                .stop_container(cname, Some(StopContainerOptions { t: 5 }))
                .await;
            let _ = self
                .docker
                .remove_container(
                    cname,
                    Some(RemoveContainerOptions {
                        force: true,
                        v: true,
                        ..Default::default()
                    }),
                )
                .await;
            self.drop_egress_proxy(cname);
        } else {
            self.drop_egress_proxy(cname);
        }
        // Safe to call unconditionally: verifies `berth.managed=true` and Docker removes the
        // network only if no other container (such as an active previous release) is still attached.
        let _ = self.remove_managed_network_checked(net).await;
    }

    async fn activate_container(
        &self,
        spec: &ContainerSpec,
        img_tag: &str,
        previous_release_id: Option<&str>,
        log_tx: &mpsc::UnboundedSender<String>,
        cancel_rx: &mut watch::Receiver<bool>,
    ) -> Result<NodeCommandResult> {
        if *cancel_rx.borrow() {
            return Err(anyhow!("Deployment cancelled"));
        }
        validate_container_spec_bounds(spec)?;
        if let Some(prev) = previous_release_id {
            validate_safe_id(prev, "previous_release_id")?;
        }
        validate_managed_image_tag(&spec.app_name, img_tag)?;

        let image_info = self
            .docker
            .inspect_image(img_tag)
            .await
            .context("Failed to inspect release image")?;

        let runtime = self.current_runtime();
        let image_user = image_info.config.as_ref().and_then(|c| c.user.as_deref());
        if runtime != "runsc" && is_root_image_user(image_user) {
            let _ = log_tx.send(
                "==> Warning: OCI image runs as root (UID 0) on a non-gVisor 'runc' host; consider setting a non-root USER in your Dockerfile.".to_string(),
            );
        }

        // Use modern `HostConfig.mounts` (`Type=tmpfs` / `Type=volume`) rather than legacy
        // `HostConfig.tmpfs` so Docker Engine registers every destination in `container.MountPoints`
        // (`IsDestinationMounted == true`), completely preventing anonymous host-disk volumes and
        // `populateVolumes` copy-up for image-declared `VOLUME` paths.
        let mut mounts = vec![
            tmpfs_mount("/tmp", 64 * 1024 * 1024),
            tmpfs_mount("/run", 16 * 1024 * 1024),
        ];

        if let Some(volumes) = image_info.config.and_then(|c| c.volumes) {
            let mut vol_paths = Vec::with_capacity(volumes.len());
            for raw_path in volumes.keys() {
                vol_paths.push(normalize_volume_path(raw_path)?);
            }
            vol_paths.sort();
            vol_paths.dedup();
            let mut shadowed_paths = Vec::new();
            for vol_path in vol_paths {
                if vol_path == "/tmp" || vol_path == "/run" {
                    continue;
                }
                if vol_path == "/data" && spec.persistent_data {
                    continue;
                }
                if shadowed_paths.len() >= MAX_SHADOWED_IMAGE_VOLUMES {
                    return Err(anyhow!(
                        "OCI image declares more than {MAX_SHADOWED_IMAGE_VOLUMES} unmanaged VOLUME paths; refusing to create unbounded anonymous volumes."
                    ));
                }
                if spec.persistent_data && vol_path.starts_with("/data/") {
                    let _ = log_tx.send(format!(
                        "==> Warning: OCI image declares nested VOLUME '{vol_path}' inside persistent '/data'; shadowing '{vol_path}' with an ephemeral 16 MiB tmpfs to prevent unmanaged anonymous volumes."
                    ));
                }
                mounts.push(tmpfs_mount(&vol_path, 16 * 1024 * 1024));
                shadowed_paths.push(vol_path);
            }
            if !shadowed_paths.is_empty() {
                let _ = log_tx.send(format!(
                    "==> Shadowing unmanaged image VOLUME path(s) with 16 MiB RAM-backed tmpfs: {}",
                    shadowed_paths.join(", ")
                ));
            }
        }

        let (net, gateway_ip) = self.ensure_network(&spec.app_id, &spec.app_name).await?;
        // Hold volume_op_lock read guard across ensure_volume -> create_container so concurrent
        // PruneOrphanVolumes cannot delete a freshly created /data volume before Docker mounts it.
        let _vol_read = self.volume_op_lock.read().await;
        if spec.persistent_data {
            let vol = self.ensure_volume(&spec.app_id, &spec.app_name).await?;
            let mut vol_labels = HashMap::new();
            vol_labels.insert("berth.managed".to_string(), "true".to_string());
            vol_labels.insert("berth.app_id".to_string(), spec.app_id.clone());
            vol_labels.insert("berth.app".to_string(), spec.app_name.clone());
            mounts.push(Mount {
                target: Some("/data".to_string()),
                source: Some(vol),
                typ: Some(MountTypeEnum::VOLUME),
                read_only: Some(false),
                volume_options: Some(MountVolumeOptions {
                    labels: Some(vol_labels),
                    ..Default::default()
                }),
                ..Default::default()
            });
        }
        let cname = container_name(&spec.app_name, &spec.release_id);

        // Remove any stale Berth-managed container with identical name defensively.
        // Fail closed if a non-Berth container collides with this name.
        if self.verify_managed_container(&cname).await?.is_some() {
            let _stopping = StoppingGuard::single(&self.stopping_containers, cname.clone());
            let _ = self
                .docker
                .remove_container(
                    &cname,
                    Some(RemoveContainerOptions {
                        force: true,
                        v: true,
                        ..Default::default()
                    }),
                )
                .await;
            self.drop_egress_proxy(&cname);
        }

        // Start built-in SSRF-filtering HTTP/HTTPS egress proxy on the isolated bridge gateway
        // when egress is enabled; keep container 100% air-gapped when egress_disabled is true.
        let mut env_vec: Vec<String> = if !spec.egress_disabled {
            spec.env
                .iter()
                .filter(|(k, _)| !is_proxy_override_env_key(k))
                .map(|(k, v)| format!("{k}={v}"))
                .collect()
        } else {
            spec.env.iter().map(|(k, v)| format!("{k}={v}")).collect()
        };
        if !spec.egress_disabled {
            let gw_ip = gateway_ip.ok_or_else(|| {
                anyhow!("Isolated Docker bridge '{net}' reported no gateway IP for Berth SSRF egress proxy.")
            })?;
            let proxy = EgressProxyHandle::start(gw_ip).await?;
            let proxy_url = proxy.proxy_url();
            env_vec.push(format!("HTTP_PROXY={proxy_url}"));
            env_vec.push(format!("HTTPS_PROXY={proxy_url}"));
            env_vec.push(format!("http_proxy={proxy_url}"));
            env_vec.push(format!("https_proxy={proxy_url}"));
            env_vec.push("NO_PROXY=localhost,127.0.0.1,::1".to_string());
            env_vec.push("no_proxy=localhost,127.0.0.1,::1".to_string());
            env_vec.push("NODE_USE_ENV_PROXY=1".to_string());
            if let Ok(mut map) = self.egress_proxies.lock() {
                map.insert(cname.clone(), (spec.app_id.clone(), proxy));
            }
        }
        env_vec.push(format!("PORT={}", spec.port));
        env_vec.push(format!("BERTH_APP={}", spec.app_name));
        env_vec.push(format!("BERTH_RELEASE={}", spec.release_id));

        let mut labels = HashMap::new();
        labels.insert("berth.managed".to_string(), "true".to_string());
        labels.insert("berth.app_id".to_string(), spec.app_id.clone());
        labels.insert("berth.app".to_string(), spec.app_name.clone());
        labels.insert("berth.release".to_string(), spec.release_id.clone());
        labels.insert(
            "berth.egress".to_string(),
            if spec.egress_disabled {
                "disabled"
            } else {
                "proxy"
            }
            .to_string(),
        );

        let mem_bytes = i64::from(spec.memory_mb)
            .checked_mul(1024 * 1024)
            .ok_or_else(|| anyhow!("Container memory_mb overflow"))?;
        let nano_cpus = (spec.cpus * 1_000_000_000.0).round() as i64;

        let mut log_opts = HashMap::new();
        log_opts.insert("max-size".to_string(), "10m".to_string());
        log_opts.insert("max-file".to_string(), "3".to_string());

        let host_config = HostConfig {
            runtime: Some(runtime.clone()),
            privileged: Some(false),
            ipc_mode: Some("private".to_string()),
            oom_kill_disable: Some(false),
            cap_drop: Some(vec!["ALL".to_string()]),
            security_opt: Some(vec!["no-new-privileges:true".to_string()]),
            readonly_rootfs: Some(spec.readonly_rootfs),
            memory: Some(mem_bytes),
            // memory_swap == memory disables swap entirely so tenants cannot thrash host swap.
            memory_swap: Some(mem_bytes),
            nano_cpus: Some(nano_cpus),
            pids_limit: Some(spec.pids_limit as i64),
            init: Some(true),
            mounts: Some(mounts),
            network_mode: Some(net.clone()),
            restart_policy: Some(bollard::models::RestartPolicy {
                name: Some(bollard::models::RestartPolicyNameEnum::UNLESS_STOPPED),
                maximum_retry_count: None,
            }),
            log_config: Some(HostConfigLogConfig {
                typ: Some("json-file".to_string()),
                config: Some(log_opts),
            }),
            ulimits: Some(vec![ResourcesUlimits {
                name: Some("nofile".to_string()),
                soft: Some(1024),
                hard: Some(2048),
            }]),
            ..Default::default()
        };

        let mut endpoints = HashMap::new();
        endpoints.insert(net.clone(), EndpointSettings::default());

        let container_cfg = Config {
            image: Some(img_tag.to_string()),
            env: Some(env_vec),
            labels: Some(labels),
            host_config: Some(host_config),
            networking_config: Some(bollard::container::NetworkingConfig {
                endpoints_config: endpoints,
            }),
            ..Default::default()
        };

        let _ = log_tx.send(format!(
            "==> Starting isolated container {cname} (runtime={}, mem={}MB, cpus={}, readonly_rootfs={}, egress={}, data_vol={}) ...",
            runtime,
            spec.memory_mb,
            spec.cpus,
            spec.readonly_rootfs,
            if spec.egress_disabled { "isolated" } else { "ssrf-proxy" },
            spec.persistent_data
        ));

        if let Err(err) = self
            .docker
            .create_container(
                Some(CreateContainerOptions {
                    name: cname.clone(),
                    platform: None,
                }),
                container_cfg,
            )
            .await
        {
            drop(_vol_read);
            self.drop_egress_proxy(&cname);
            let _ = self.remove_managed_network_checked(&net).await;
            return Err(anyhow!("Failed to create application container: {err}"));
        }
        drop(_vol_read);

        if let Err(err) = self
            .docker
            .start_container(&cname, None::<StartContainerOptions<String>>)
            .await
        {
            self.cleanup_candidate_container(&cname, &net).await;
            return Err(anyhow!("Failed to start application container: {err}"));
        }

        let container_ip = match self.wait_for_container_ip(&cname, &net, cancel_rx).await {
            Ok(ip) => ip,
            Err(err) => {
                let logs = self.tail_logs_string(&cname, 40).await;
                if !logs.is_empty() {
                    let _ = log_tx.send("--- Candidate container logs ---".to_string());
                    for line in logs.lines() {
                        let _ = log_tx.send(truncate_log_line(line, MAX_LOG_LINE_BYTES));
                    }
                }
                self.cleanup_candidate_container(&cname, &net).await;
                return Err(err);
            }
        };

        let probe_start = Instant::now();
        let _ = log_tx.send(format!(
            "==> Running health check ({:?} {}:{}{}, timeout {}s) ...",
            spec.health_mode, container_ip, spec.port, spec.health_path, spec.health_timeout
        ));

        if let Err(err) = self
            .wait_healthy(&cname, &container_ip, spec, cancel_rx)
            .await
        {
            let _ = log_tx.send(format!("==> Health check failed: {err}"));
            let logs = self.tail_logs_string(&cname, 60).await;
            if !logs.is_empty() {
                let _ = log_tx.send("--- Candidate container logs (last 60 lines) ---".to_string());
                for line in logs.lines() {
                    let _ = log_tx.send(truncate_log_line(line, MAX_LOG_LINE_BYTES));
                }
            }
            self.cleanup_candidate_container(&cname, &net).await;
            return Err(anyhow!(
                "Health check failed ({err}); previous release remains untouched"
            ));
        }

        if *cancel_rx.borrow() {
            self.cleanup_candidate_container(&cname, &net).await;
            return Err(anyhow!("Deployment cancelled before traffic cutover"));
        }

        let health_ms = probe_start.elapsed().as_millis() as u64;
        let _ = log_tx.send(format!("==> Health check passed in {health_ms}ms"));

        // Atomic in-process reverse-tunnel cutover (zero downtime!).
        // `allowed_ports` is authoritative (empty for unexposed background workers).
        self.routes.upsert(RouteEntry {
            app_id: spec.app_id.clone(),
            app_name: spec.app_name.clone(),
            release_id: spec.release_id.clone(),
            upstream_ip: container_ip.clone(),
            allowed_ports: spec.allowed_ports.clone(),
        });
        info!(
            app = %spec.app_name,
            allowed_ports = ?spec.allowed_ports,
            upstream = %format_http_host_port(&container_ip, spec.port),
            "route switched"
        );

        // Gracefully retire previous Berth-managed release container after traffic switched.
        if let Some(prev) = previous_release_id {
            if prev != spec.release_id {
                let old_cname = container_name(&spec.app_name, prev);
                match self.verify_managed_container(&old_cname).await {
                    Ok(Some(_)) => {
                        let _ =
                            log_tx.send(format!("==> Retiring previous container {old_cname} ..."));
                        let _stopping =
                            StoppingGuard::single(&self.stopping_containers, old_cname.clone());
                        let _ = self
                            .docker
                            .stop_container(&old_cname, Some(StopContainerOptions { t: 15 }))
                            .await;
                        let _ = self
                            .docker
                            .remove_container(
                                &old_cname,
                                Some(RemoveContainerOptions {
                                    force: true,
                                    v: true,
                                    ..Default::default()
                                }),
                            )
                            .await;
                        self.drop_egress_proxy(&old_cname);
                    }
                    Ok(None) => {}
                    Err(err) => {
                        warn!(container = %old_cname, error = %err, "refusing to retire unmanaged container");
                    }
                }
            }
        }

        Ok(NodeCommandResult::Deployed {
            image_tag: img_tag.to_string(),
            container_ip,
            health_ms,
            pruned_image_tags: Vec::new(),
        })
    }

    async fn wait_for_container_ip(
        &self,
        cname: &str,
        net: &str,
        cancel_rx: &mut watch::Receiver<bool>,
    ) -> Result<String> {
        for _ in 0..20 {
            if *cancel_rx.borrow() {
                return Err(anyhow!(
                    "Deployment cancelled while waiting for container IP"
                ));
            }
            let info = self.docker.inspect_container(cname, None).await?;
            if let Some(st) = info.state.as_ref() {
                if st.running == Some(false) && st.restarting != Some(true) {
                    let exit_code = st.exit_code.unwrap_or(-1);
                    return Err(anyhow!(
                        "Container '{cname}' exited before obtaining an IP (exit_code={exit_code})"
                    ));
                }
            }
            if let Some(ip) = info
                .network_settings
                .and_then(|ns| ns.networks)
                .and_then(|mut nets| nets.remove(net))
                .and_then(|ep| ep.ip_address)
                .filter(|ip| !ip.is_empty())
            {
                return Ok(ip);
            }
            tokio::select! {
                biased;
                _ = cancel_rx.changed() => {
                    if *cancel_rx.borrow() {
                        return Err(anyhow!("Deployment cancelled while waiting for container IP"));
                    }
                }
                _ = tokio::time::sleep(Duration::from_millis(150)) => {}
            }
        }
        Err(anyhow!(
            "Container '{cname}' did not obtain an IP on network '{net}'"
        ))
    }

    async fn wait_healthy(
        &self,
        cname: &str,
        ip: &str,
        spec: &ContainerSpec,
        cancel_rx: &mut watch::Receiver<bool>,
    ) -> Result<()> {
        if spec.health_mode == HealthMode::None {
            for attempt in 0..3 {
                if *cancel_rx.borrow() {
                    return Err(anyhow!("Deployment cancelled during startup verification"));
                }
                match self.docker.inspect_container(cname, None).await {
                    Ok(info) => {
                        let running = info
                            .state
                            .as_ref()
                            .and_then(|state| state.running)
                            .unwrap_or(false);
                        let restarting = info
                            .state
                            .as_ref()
                            .and_then(|state| state.restarting)
                            .unwrap_or(false);
                        let restart_count = info.restart_count.unwrap_or(0);
                        if !running || restarting || restart_count > 0 {
                            let exit_code = info
                                .state
                                .as_ref()
                                .and_then(|state| state.exit_code)
                                .unwrap_or(-1);
                            return Err(anyhow!(
                                "container exited or crash-looped early (exit_code={exit_code}, restarts={restart_count})"
                            ));
                        }
                    }
                    Err(e) if attempt == 2 => {
                        return Err(anyhow!("could not inspect container: {e}"));
                    }
                    Err(_) => {}
                }
                if attempt < 2 {
                    tokio::select! {
                        biased;
                        _ = cancel_rx.changed() => {
                            if *cancel_rx.borrow() {
                                return Err(anyhow!("Deployment cancelled during startup verification"));
                            }
                        }
                        _ = tokio::time::sleep(Duration::from_millis(500)) => {}
                    }
                }
            }
            return Ok(());
        }

        validate_port(spec.port).map_err(|e| anyhow!("{e}"))?;
        let health_path = validate_health_path(&spec.health_path).map_err(|e| anyhow!("{e}"))?;
        let http_probe_url = if spec.health_mode == HealthMode::Http {
            Some(build_verified_http_health_url(ip, spec.port, &health_path)?)
        } else {
            None
        };

        let bounded_timeout = spec
            .health_timeout
            .clamp(MIN_HEALTH_TIMEOUT_SECS, MAX_HEALTH_TIMEOUT_SECS);
        let deadline = Instant::now() + Duration::from_secs(u64::from(bounded_timeout));

        let mut last_err = "no response yet".to_string();

        while Instant::now() < deadline {
            if *cancel_rx.borrow() {
                return Err(anyhow!("Deployment cancelled during health check"));
            }
            if let Ok(info) = self.docker.inspect_container(cname, None).await {
                let running = info.state.as_ref().and_then(|s| s.running).unwrap_or(false);
                let restarting = info
                    .state
                    .as_ref()
                    .and_then(|s| s.restarting)
                    .unwrap_or(false);
                let restart_count = info.restart_count.unwrap_or(0);
                if !running || restarting || restart_count > 0 {
                    let exit_code = info.state.as_ref().and_then(|s| s.exit_code).unwrap_or(-1);
                    return Err(anyhow!(
                        "container exited or crash-looped early (exit_code={exit_code}, restarts={restart_count})"
                    ));
                }
            }

            match spec.health_mode {
                HealthMode::Tcp => {
                    match tokio::time::timeout(
                        Duration::from_secs(2),
                        TcpStream::connect((ip, spec.port)),
                    )
                    .await
                    {
                        Ok(Ok(_)) => return Ok(()),
                        Ok(Err(e)) => last_err = e.to_string(),
                        Err(_) => last_err = "TCP connect timeout".into(),
                    }
                }
                HealthMode::None => return Ok(()),
                HealthMode::Http => {
                    let probe_url = http_probe_url
                        .as_ref()
                        .ok_or_else(|| anyhow!("Missing verified HTTP health check URL"))?;
                    match self.health_http.get(probe_url.clone()).send().await {
                        Ok(resp) => {
                            let code = resp.status().as_u16();
                            let strict = health_path != "/";
                            if (strict && (200..400).contains(&code))
                                || (!strict && (100..500).contains(&code))
                            {
                                return Ok(());
                            }
                            last_err = format!("HTTP {code}");
                        }
                        Err(e) => last_err = e.to_string(),
                    }
                }
            }
            tokio::select! {
                biased;
                _ = cancel_rx.changed() => {
                    if *cancel_rx.borrow() {
                        return Err(anyhow!("Deployment cancelled during health check"));
                    }
                }
                _ = tokio::time::sleep(Duration::from_millis(750)) => {}
            }
        }
        Err(anyhow!(
            "timed out after {}s ({last_err})",
            spec.health_timeout
        ))
    }

    async fn tail_logs_string(&self, cname: &str, tail: u32) -> String {
        let mut out = String::new();
        let mut stream = self.docker.logs::<String>(
            cname,
            Some(LogsOptions {
                stdout: true,
                stderr: true,
                tail: tail.to_string(),
                ..Default::default()
            }),
        );
        while let Some(Ok(chunk)) = stream.next().await {
            let s = chunk.to_string();
            let remaining = MAX_TAIL_LOG_BYTES.saturating_sub(out.len());
            if remaining == 0 {
                out.push_str("\n...[log tail truncated]\n");
                break;
            }
            if s.len() <= remaining {
                out.push_str(&s);
            } else {
                let mut end = remaining;
                while end > 0 && !s.is_char_boundary(end) {
                    end -= 1;
                }
                out.push_str(&s[..end]);
                out.push_str("\n...[log tail truncated]\n");
                break;
            }
        }
        out
    }

    async fn remove_image_quiet(&self, tag: &str) -> Result<()> {
        if !has_berth_managed_repo_tag(Some(std::slice::from_ref(&tag.to_string()))) {
            warn!(
                tag = %tag,
                "refusing to remove non-Berth-managed Docker image tag"
            );
            return Ok(());
        }
        let _ = self
            .docker
            .remove_image(
                tag,
                Some(RemoveImageOptions {
                    force: true,
                    ..Default::default()
                }),
                None,
            )
            .await;
        Ok(())
    }

    async fn prune_old_images(
        &self,
        app_name: &str,
        active_tag: &str,
        previous_tag: Option<&str>,
        known_image_tags: &[String],
        keep: usize,
    ) -> Vec<String> {
        let mut pruned = Vec::new();
        for tag in
            select_image_tags_to_prune(app_name, active_tag, previous_tag, known_image_tags, keep)
        {
            if validate_managed_image_tag(app_name, &tag).is_err() {
                continue;
            }
            match self
                .docker
                .remove_image(
                    &tag,
                    Some(RemoveImageOptions {
                        force: true,
                        ..Default::default()
                    }),
                    None,
                )
                .await
            {
                Ok(_)
                | Err(bollard::errors::Error::DockerResponseServerError {
                    status_code: 404, ..
                }) => {
                    pruned.push(tag);
                }
                Err(err) => {
                    warn!(tag = %tag, error = %err, "failed to prune old release image tag");
                }
            }
        }
        pruned
    }
}

fn retain_proxies_except_app<T>(map: &mut HashMap<String, (String, T)>, app_id: &str) {
    map.retain(|_, (entry_app_id, _)| entry_app_id != app_id);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn image_pruning_deduplicates_tags_and_counts_active_tag_against_keep() {
        // rel-1 was deployed, then restarted 3 times (all reusing berth/demo:rel-1), then rel-5 deployed.
        let known = vec![
            "berth/demo:rel-1".to_string(),
            "berth/demo:rel-1".to_string(),
            "berth/demo:rel-1".to_string(),
            "berth/demo:rel-1".to_string(),
        ];
        let to_prune = select_image_tags_to_prune(
            "demo",
            "berth/demo:rel-5",
            Some("berth/demo:rel-1"),
            &known,
            3,
        );
        assert!(to_prune.is_empty());

        // 3 prior tags + new active tag r4 = 4 unique tags, keep 3 -> prunes r1!
        let prior = vec![
            "berth/demo:r1".to_string(),
            "berth/demo:r2".to_string(),
            "berth/demo:r3".to_string(),
        ];
        let pruned =
            select_image_tags_to_prune("demo", "berth/demo:r4", Some("berth/demo:r3"), &prior, 3);
        assert_eq!(pruned, vec!["berth/demo:r1".to_string()]);

        // 4 prior tags + active r5 = 5 unique tags, keep 3 -> prunes r1, preserves protected previous r2.
        let distinct = vec![
            "berth/demo:r1".to_string(),
            "berth/demo:r2".to_string(),
            "berth/demo:r3".to_string(),
            "berth/demo:r4".to_string(),
        ];
        let pruned2 = select_image_tags_to_prune(
            "demo",
            "berth/demo:r5",
            Some("berth/demo:r2"),
            &distinct,
            3,
        );
        assert_eq!(pruned2, vec!["berth/demo:r1".to_string()]);

        // Poisoned Hub-supplied non-managed / cross-app tags must NEVER be pruned or distort keep count.
        let poisoned = vec![
            "postgres:16".to_string(),
            "docker.io/library/redis:7".to_string(),
            "berth/other-app:r0".to_string(),
            "sha256:0123456789abcdef".to_string(),
            "berth/demo:r1".to_string(),
            "berth/demo:r2".to_string(),
        ];
        let pruned_safe = select_image_tags_to_prune(
            "demo",
            "berth/demo:r3",
            Some("berth/demo:r2"),
            &poisoned,
            3,
        );
        assert!(pruned_safe.is_empty());

        let poisoned_over = vec![
            "postgres:16".to_string(),
            "berth/other-app:r0".to_string(),
            "berth/demo:r1".to_string(),
            "berth/demo:r2".to_string(),
            "berth/demo:r3".to_string(),
        ];
        let pruned_only_managed = select_image_tags_to_prune(
            "demo",
            "berth/demo:r4",
            Some("berth/demo:r3"),
            &poisoned_over,
            3,
        );
        assert_eq!(pruned_only_managed, vec!["berth/demo:r1".to_string()]);
    }

    #[test]
    fn managed_image_tag_isolation_blocks_unmanaged_cross_app_and_global_fast_path() {
        // 1. ActivateRelease / validate_managed_image_tag strict scoping
        assert!(validate_managed_image_tag("demo", "berth/demo:r1").is_ok());
        assert!(validate_managed_image_tag("my-app", "berth/my-app:rel_2026.12-01").is_ok());
        assert!(validate_managed_image_tag("demo", "postgres:16").is_err());
        assert!(validate_managed_image_tag("demo", "docker.io/library/alpine:latest").is_err());
        assert!(validate_managed_image_tag("demo", "sha256:deadbeef").is_err());
        assert!(validate_managed_image_tag("demo", "berth/other:r1").is_err());
        assert!(validate_managed_image_tag("demo", "berth/demo:").is_err());
        assert!(validate_managed_image_tag("demo", "berth/demo:r1@sha256:abc").is_err());
        assert!(validate_managed_image_tag("demo", "berth/demo:r1/evil").is_err());
        assert!(validate_managed_image_tag("demo", "berth/demo:r1:extra").is_err());
        assert!(validate_managed_image_tag("demo", "berth/demo:r 1").is_err());
        assert!(
            validate_managed_image_tag("demo", &format!("berth/demo:{}", "a".repeat(129))).is_err()
        );
        assert!(
            validate_managed_image_tag("demo", &format!("berth/demo:{}", "a".repeat(128))).is_ok()
        );
        // Invalid or whitespace-padded app_name rejected fail-closed
        assert!(validate_managed_image_tag("*", "berth/*:r1").is_err());
        assert!(validate_managed_image_tag("../evil", "berth/../evil:r1").is_err());
        assert!(validate_managed_image_tag(" demo", "berth/ demo:r1").is_err());
        assert!(validate_managed_image_tag("admin", "berth/admin:r1").is_err());

        // 2. CleanupRelease image_tag validation: empty ok, managed ok, unmanaged rejected fail-closed
        assert_eq!(
            validate_cleanup_release_image_tag("demo", "").unwrap(),
            None
        );
        assert_eq!(
            validate_cleanup_release_image_tag("demo", "berth/demo:r1").unwrap(),
            Some("berth/demo:r1")
        );
        assert!(validate_cleanup_release_image_tag("demo", "postgres:16").is_err());
        assert!(validate_cleanup_release_image_tag("demo", "berth/other:r1").is_err());

        // 3. Remove tag collection filters out unmanaged and cross-app Hub-supplied entries
        let hub_tags = vec![
            "postgres:16".to_string(),
            "berth/other:r1".to_string(),
            "berth/demo:r1".to_string(),
            "".to_string(),
        ];
        let rels = vec!["r2".to_string(), "../bad".to_string()];
        let discovered = vec![
            "berth/demo:r3".to_string(),
            "berth/other:r9".to_string(),
            "nginx:latest".to_string(),
        ];
        assert_eq!(
            collect_managed_remove_image_tags("demo", &hub_tags, &rels, &discovered),
            vec![
                "berth/demo:r1".to_string(),
                "berth/demo:r2".to_string(),
                "berth/demo:r3".to_string(),
            ]
        );
        assert!(collect_managed_remove_image_tags("*", &hub_tags, &rels, &discovered).is_empty());

        // 4. prepare_berth_image fast-path requires an existing valid berth/ repo tag
        assert!(!has_berth_managed_repo_tag(None));
        assert!(!has_berth_managed_repo_tag(Some(&[])));
        assert!(!has_berth_managed_repo_tag(Some(&[
            "postgres:16".to_string(),
            "docker.io/library/alpine:latest".to_string(),
        ])));
        assert!(!has_berth_managed_repo_tag(Some(&[
            "berth-e2e-http:v1".to_string(),
            "berth/demo:".to_string(),
            "berth/../evil:r1".to_string(),
        ])));
        assert!(has_berth_managed_repo_tag(Some(&[
            "postgres:16".to_string(),
            "berth/demo:r1".to_string(),
        ])));
    }

    #[test]
    fn normalize_volume_path_validates_strictly_and_collapses_slashes() {
        assert_eq!(normalize_volume_path("/data/").unwrap(), "/data");
        assert_eq!(
            normalize_volume_path("//var//data///").unwrap(),
            "/var/data"
        );
        assert_eq!(normalize_volume_path("///tmp//").unwrap(), "/tmp");
        assert_eq!(
            normalize_volume_path("/var/cache/nginx").unwrap(),
            "/var/cache/nginx"
        );
        assert!(normalize_volume_path("/").is_err());
        assert!(normalize_volume_path("///").is_err());
        assert!(normalize_volume_path("relative/path").is_err());
        assert!(normalize_volume_path("/var/../etc").is_err());
        assert!(normalize_volume_path("/var/./data").is_err());
        assert!(normalize_volume_path("/var/\0bad").is_err());
        assert!(normalize_volume_path("/var/data ").is_err());
        assert!(normalize_volume_path(" /var/data").is_err());
    }

    #[test]
    fn truncate_log_line_preserves_utf8_boundaries() {
        let s = "你好世界".repeat(10);
        let t = truncate_log_line(&s, 10);
        assert!(t.ends_with("...[truncated]"));
        assert!(t.is_char_boundary(t.len()));
    }

    #[test]
    fn format_http_host_port_brackets_ipv6() {
        assert_eq!(format_http_host_port("172.18.0.2", 8080), "172.18.0.2:8080");
        assert_eq!(format_http_host_port("fd00::2", 8080), "[fd00::2]:8080");
    }

    #[test]
    fn tmpfs_mount_sets_bounded_size_mode_and_omits_vfs_options() {
        // Moby rejects VFS flags (`noexec`/`nosuid`/`nodev`) in `MountTmpfsOptions.options` on
        // Docker API >= 1.46 and enforces `rw,nosuid,nodev,noexec` unconditionally for `Type=tmpfs`.
        let m = tmpfs_mount("/tmp", 64 * 1024 * 1024);
        assert_eq!(m.target.as_deref(), Some("/tmp"));
        assert_eq!(m.typ, Some(MountTypeEnum::TMPFS));
        assert_eq!(m.read_only, Some(false));
        let opts = m.tmpfs_options.expect("tmpfs_options must be set");
        assert_eq!(opts.size_bytes, Some(64 * 1024 * 1024));
        assert_eq!(opts.mode, Some(0o1777));
        assert!(opts.options.is_none());
    }

    #[test]
    fn resolved_registry_ip_validation_blocks_private_and_empty() {
        use std::net::{Ipv4Addr, Ipv6Addr};
        assert!(validate_resolved_registry_ips("empty.example", &[]).is_err());
        assert!(validate_resolved_registry_ips(
            "public.example",
            &[IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))]
        )
        .is_ok());
        assert!(validate_resolved_registry_ips(
            "imds.nip.io",
            &[
                IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
                IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
            ]
        )
        .is_err());
        assert!(validate_resolved_registry_ips(
            "rebind.example",
            &[IpAddr::V6(Ipv6Addr::LOCALHOST)]
        )
        .is_err());
        assert!(validate_resolved_registry_ips(
            "tailscale.example",
            &[IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1))]
        )
        .is_err());
    }

    #[test]
    fn root_image_user_detection_handles_oci_variants() {
        assert!(is_root_image_user(None));
        assert!(is_root_image_user(Some("")));
        assert!(is_root_image_user(Some("  ")));
        assert!(is_root_image_user(Some("root")));
        assert!(is_root_image_user(Some("root:root")));
        assert!(is_root_image_user(Some("0")));
        assert!(is_root_image_user(Some("0:0")));
        assert!(is_root_image_user(Some("0:1000")));
        assert!(!is_root_image_user(Some("1000")));
        assert!(!is_root_image_user(Some("1000:1000")));
        assert!(!is_root_image_user(Some("appuser")));
        assert!(!is_root_image_user(Some("65532:65532")));
    }

    #[test]
    fn default_local_node_config_uses_curated_trusted_registries_and_2048mb() {
        let cfg = LocalNodeConfig::default();
        assert!(!cfg.allow_runc);
        assert!(cfg.accepting_deploys);
        assert_eq!(cfg.max_image_size_mb, 2048);
        assert_eq!(
            cfg.allowed_images,
            DEFAULT_ALLOWED_IMAGES
                .iter()
                .map(|s| (*s).to_string())
                .collect::<Vec<_>>()
        );

        // Local-push-only mode (empty allowlist) still permits berth:// releases while blocking remote pulls.
        let berth_ref = format!("berth://my-app@sha256:{}", "a".repeat(64));
        assert!(matches!(
            check_deploy_image_allowed(&[], &berth_ref).unwrap(),
            ImageRefKind::BerthLocal(_)
        ));
        assert!(check_deploy_image_allowed(&[], "docker.io/library/alpine:latest").is_err());
    }

    #[test]
    fn drain_guard_managed_labels_and_orphan_volume_selection() {
        assert!(check_accepting_deploys(true).is_ok());
        let drain_err = check_accepting_deploys(false).unwrap_err();
        assert!(drain_err.to_string().contains("drain mode"));

        assert!(!is_berth_managed_labels(None));
        let mut non_berth = HashMap::new();
        non_berth.insert("com.example".into(), "true".into());
        assert!(!is_berth_managed_labels(Some(&non_berth)));
        non_berth.insert("berth.managed".into(), "false".into());
        assert!(!is_berth_managed_labels(Some(&non_berth)));
        non_berth.insert("berth.managed".into(), "true".into());
        assert!(is_berth_managed_labels(Some(&non_berth)));

        let orphans = vec![
            OrphanVolumeView {
                name: "berth-vol-a".into(),
                app_id: "id-a".into(),
                app_name: "app-a".into(),
                size_bytes: Some(1024),
                created_at: String::new(),
            },
            OrphanVolumeView {
                name: "berth-vol-b".into(),
                app_id: "id-b".into(),
                app_name: "app-b".into(),
                size_bytes: None,
                created_at: String::new(),
            },
        ];
        // Requesting an unmanaged / unknown volume name must NEVER select anything outside `orphans`.
        let sel = select_orphan_volumes_to_prune(
            &orphans,
            &["berth-vol-a".into(), "pgdata-prod".into()],
            false,
        );
        assert_eq!(sel.len(), 1);
        assert_eq!(sel[0].name, "berth-vol-a");

        let sel_all = select_orphan_volumes_to_prune(&orphans, &[], true);
        assert_eq!(sel_all.len(), 2);
    }

    #[tokio::test]
    async fn wait_cancelled_and_dns_ssrf_guard_behave_cleanly() {
        let (tx, mut rx) = watch::channel(false);
        let cancel_handle = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(15)).await;
            let _ = tx.send(true);
        });
        tokio::time::timeout(Duration::from_secs(1), wait_cancelled(&mut rx))
            .await
            .expect("wait_cancelled must wake when cancel flag flips true");
        let _ = cancel_handle.await;

        // Dropping the sender without setting true must NOT trigger cancellation.
        let (drop_tx, mut drop_rx) = watch::channel(false);
        drop(drop_tx);
        assert!(
            tokio::time::timeout(Duration::from_millis(30), wait_cancelled(&mut drop_rx))
                .await
                .is_err()
        );

        // Literal private/metadata IPs rejected immediately without DNS.
        let (_tx2, mut rx2) = watch::channel(false);
        assert!(verify_public_registry_dns("169.254.169.254", 443, &mut rx2)
            .await
            .is_err());
        assert!(verify_public_registry_dns("127.0.0.1", 5000, &mut rx2)
            .await
            .is_err());
        assert!(verify_public_registry_dns("1.1.1.1", 443, &mut rx2)
            .await
            .is_ok());

        // Pre-cancelled lookup aborts immediately.
        let (_tx3, mut rx3) = watch::channel(true);
        let err = verify_public_registry_dns("registry.example.invalid", 443, &mut rx3)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("cancelled"));
    }

    fn sample_valid_spec() -> ContainerSpec {
        ContainerSpec {
            app_id: "app-123e4567".into(),
            app_name: "demo-app".into(),
            release_id: "rel-2026.12-01".into(),
            port: 8080,
            allowed_ports: vec![],
            env: std::collections::BTreeMap::new(),
            health_mode: HealthMode::Http,
            health_path: "/healthz".into(),
            health_timeout: 30,
            memory_mb: 256,
            cpus: 0.5,
            pids_limit: 256,
            readonly_rootfs: true,
            egress_disabled: true,
            persistent_data: false,
        }
    }

    #[test]
    fn safe_identifier_validators_reject_path_traversal_and_url_smuggling() {
        assert!(validate_safe_app_name("demo-app").is_ok());
        assert!(validate_safe_app_name(" demo-app").is_err());
        assert!(validate_safe_app_name("demo-app ").is_err());
        assert!(validate_safe_app_name("../postgres").is_err());
        assert!(validate_safe_app_name("admin").is_err());
        assert!(validate_safe_app_name("a/b").is_err());

        assert!(validate_safe_id("app-123e4567_v1.0", "app_id").is_ok());
        assert!(validate_safe_id(&"a".repeat(128), "release_id").is_ok());
        assert!(validate_safe_id("", "app_id").is_err());
        assert!(validate_safe_id(&"a".repeat(129), "app_id").is_err());
        assert!(validate_safe_id(".", "app_id").is_err());
        assert!(validate_safe_id("..", "app_id").is_err());
        assert!(validate_safe_id("/../postgres", "release_id").is_err());
        assert!(validate_safe_id("../prod_pgdata", "purge_volume_app_id").is_err());
        assert!(validate_safe_id("a..b", "release_id").is_err());
        assert!(validate_safe_id("id\\evil", "app_id").is_err());
        assert!(validate_safe_id("id?force=1", "app_id").is_err());
        assert!(validate_safe_id("id#frag", "app_id").is_err());
        assert!(validate_safe_id("id%2f..%2fpg", "app_id").is_err());
        assert!(validate_safe_id(" id ", "app_id").is_err());
    }

    #[test]
    fn verified_http_health_url_blocks_authority_ssrf_and_supports_ipv4_ipv6() {
        let ok_v4 = build_verified_http_health_url("172.18.0.2", 8080, "/healthz?ok=1").unwrap();
        assert_eq!(ok_v4.as_str(), "http://172.18.0.2:8080/healthz?ok=1");

        let ok_empty = build_verified_http_health_url("172.18.0.2", 80, "").unwrap();
        assert_eq!(ok_empty.as_str(), "http://172.18.0.2/");

        let ok_v6 = build_verified_http_health_url("fd00::2", 8080, "/ready").unwrap();
        assert_eq!(ok_v6.as_str(), "http://[fd00::2]:8080/ready");

        // Compromised Hub SSRF payloads via @userinfo / host override / invalid port / invalid IP
        assert!(build_verified_http_health_url(
            "172.18.0.2",
            8080,
            "@169.254.169.254/latest/meta-data/"
        )
        .is_err());
        assert!(build_verified_http_health_url(
            "172.18.0.2",
            8080,
            "@127.0.0.1:8081/api/v1/health"
        )
        .is_err());
        assert!(build_verified_http_health_url("172.18.0.2", 8080, "http://evil.com/").is_err());
        assert!(build_verified_http_health_url("172.18.0.2", 0, "/health").is_err());
        assert!(
            build_verified_http_health_url("172.18.0.2@169.254.169.254", 8080, "/health").is_err()
        );
        assert!(build_verified_http_health_url("172.18.0.2", 8080, "/bad\r\npath").is_err());
    }

    #[test]
    fn container_spec_bounds_enforce_node_cgroup_timeout_and_identifier_limits() {
        assert!(validate_container_spec_bounds(&sample_valid_spec()).is_ok());

        let mut bad_mem_zero = sample_valid_spec();
        bad_mem_zero.memory_mb = 0;
        assert!(validate_container_spec_bounds(&bad_mem_zero).is_err());

        let mut bad_mem_high = sample_valid_spec();
        bad_mem_high.memory_mb = MAX_CONTAINER_MEMORY_MB + 1;
        assert!(validate_container_spec_bounds(&bad_mem_high).is_err());

        for bad_cpu in [0.0, -1.0, f64::NAN, f64::INFINITY, MAX_CONTAINER_CPUS + 0.1] {
            let mut s = sample_valid_spec();
            s.cpus = bad_cpu;
            assert!(validate_container_spec_bounds(&s).is_err());
        }

        let mut bad_pids_zero = sample_valid_spec();
        bad_pids_zero.pids_limit = 0;
        assert!(validate_container_spec_bounds(&bad_pids_zero).is_err());

        let mut bad_pids_high = sample_valid_spec();
        bad_pids_high.pids_limit = MAX_CONTAINER_PIDS + 1;
        assert!(validate_container_spec_bounds(&bad_pids_high).is_err());

        let mut bad_timeout_low = sample_valid_spec();
        bad_timeout_low.health_timeout = 4;
        assert!(validate_container_spec_bounds(&bad_timeout_low).is_err());

        let mut bad_timeout_high = sample_valid_spec();
        bad_timeout_high.health_timeout = 65_535;
        assert!(validate_container_spec_bounds(&bad_timeout_high).is_err());

        let mut bad_port = sample_valid_spec();
        bad_port.port = 0;
        assert!(validate_container_spec_bounds(&bad_port).is_err());

        let mut bad_health_path = sample_valid_spec();
        bad_health_path.health_path = "@169.254.169.254/latest/meta-data/".into();
        assert!(validate_container_spec_bounds(&bad_health_path).is_err());

        let mut bad_rel = sample_valid_spec();
        bad_rel.release_id = "/../postgres".into();
        assert!(validate_container_spec_bounds(&bad_rel).is_err());

        let mut bad_app_id = sample_valid_spec();
        bad_app_id.app_id = "/../prod_pgdata".into();
        assert!(validate_container_spec_bounds(&bad_app_id).is_err());
    }

    #[test]
    fn local_berth_image_cache_fast_path_requires_sha256_exact_id_and_berth_tag() {
        let digest = format!("sha256:{}", "a".repeat(64));
        let other_digest = format!("sha256:{}", "b".repeat(64));
        let managed_tags = vec!["berth/demo:r1".to_string()];
        let unmanaged_tags = vec!["postgres:16".to_string()];

        assert!(can_reuse_local_berth_image_cache(
            &digest,
            Some(&digest),
            Some(&managed_tags)
        ));
        // Non-sha256 config_digest (e.g. "berth/other:r1") rejected even if inspect.id matched
        assert!(!can_reuse_local_berth_image_cache(
            "berth/other:r1",
            Some("berth/other:r1"),
            Some(&managed_tags)
        ));
        // Mismatched Docker inspect.id rejected (e.g. OCI index digest != config digest)
        assert!(!can_reuse_local_berth_image_cache(
            &digest,
            Some(&other_digest),
            Some(&managed_tags)
        ));
        assert!(!can_reuse_local_berth_image_cache(
            &digest,
            None,
            Some(&managed_tags)
        ));
        // Unmanaged local host image without berth/ tag rejected
        assert!(!can_reuse_local_berth_image_cache(
            &digest,
            Some(&digest),
            Some(&unmanaged_tags)
        ));
        assert!(!can_reuse_local_berth_image_cache(
            &digest,
            Some(&digest),
            None
        ));
    }

    #[test]
    fn drop_app_egress_proxies_matches_exact_app_id_not_name_prefix() {
        let mut map: HashMap<String, (String, &str)> = HashMap::new();
        map.insert(
            container_name("api", "rel-1"),
            ("app-id-api".to_string(), "handle-api"),
        );
        map.insert(
            container_name("api-prod", "rel-2"),
            ("app-id-api-prod".to_string(), "handle-api-prod"),
        );

        retain_proxies_except_app(&mut map, "app-id-api");
        assert!(!map.contains_key(&container_name("api", "rel-1")));
        assert!(
            map.contains_key(&container_name("api-prod", "rel-2")),
            "prefix-sibling app 'api-prod' egress proxy must never be dropped when stopping 'api'"
        );
    }

    #[test]
    fn stopping_guard_refcounts_overlapping_stop_operations() {
        let counts: StdMutex<HashMap<String, usize>> = StdMutex::new(HashMap::new());
        let g1 = StoppingGuard::single(&counts, "/berth-api-r1".to_string());
        let g2 = StoppingGuard::single(&counts, "berth-api-r1".to_string());
        assert_eq!(counts.lock().unwrap().get("berth-api-r1"), Some(&2));
        drop(g1);
        assert_eq!(
            counts.lock().unwrap().get("berth-api-r1"),
            Some(&1),
            "dropping first overlapping guard must keep container marked stopping"
        );
        drop(g2);
        assert!(
            !counts.lock().unwrap().contains_key("berth-api-r1"),
            "container must clear stopping state once all overlapping guards drop"
        );
    }

    #[test]
    fn reconciled_proxy_insert_rejects_stopping_or_lifecycle_gen_race() {
        let stopping: StdMutex<HashMap<String, usize>> = StdMutex::new(HashMap::new());
        let proxies: StdMutex<HashMap<String, (String, &str)>> = StdMutex::new(HashMap::new());
        let gen = AtomicU64::new(7);

        // 1. Active StoppingGuard blocks registration.
        let g = StoppingGuard::single(&stopping, "berth-api-r1".to_string());
        assert!(!try_insert_reconciled_proxy(
            &stopping,
            &proxies,
            &gen,
            7,
            "berth-api-r1",
            "app-1".into(),
            "h-blocked"
        ));
        assert!(proxies.lock().unwrap().is_empty());
        drop(g);

        // 2. Concurrent stop + drop_egress_proxy completed (guard dropped, generation bumped) blocks registration.
        gen.fetch_add(1, Ordering::SeqCst);
        assert!(!try_insert_reconciled_proxy(
            &stopping,
            &proxies,
            &gen,
            7,
            "berth-api-r1",
            "app-1".into(),
            "h-stale-gen"
        ));
        assert!(proxies.lock().unwrap().is_empty());

        // 3. Matching generation and no active StoppingGuard inserts cleanly.
        assert!(try_insert_reconciled_proxy(
            &stopping,
            &proxies,
            &gen,
            8,
            "berth-api-r1",
            "app-1".into(),
            "h-ok"
        ));
        assert_eq!(
            proxies.lock().unwrap().get("berth-api-r1"),
            Some(&("app-1".to_string(), "h-ok"))
        );

        // 4. Duplicate registration for the same container is rejected without replacing active proxy.
        assert!(!try_insert_reconciled_proxy(
            &stopping,
            &proxies,
            &gen,
            8,
            "berth-api-r1",
            "app-1".into(),
            "h-dup"
        ));
        assert_eq!(
            proxies.lock().unwrap().get("berth-api-r1"),
            Some(&("app-1".to_string(), "h-ok"))
        );
    }

    #[test]
    fn active_app_guard_refcounts_overlapping_deploys() {
        let active: StdMutex<HashMap<String, usize>> = StdMutex::new(HashMap::new());
        let g1 = ActiveAppGuard::enter(&active, "app-1");
        let g2 = ActiveAppGuard::enter(&active, "app-1");
        let g3 = ActiveAppGuard::enter(&active, "app-2");
        assert_eq!(active.lock().unwrap().get("app-1"), Some(&2));
        assert_eq!(active.lock().unwrap().get("app-2"), Some(&1));
        drop(g1);
        assert_eq!(active.lock().unwrap().get("app-1"), Some(&1));
        drop(g2);
        assert!(!active.lock().unwrap().contains_key("app-1"));
        assert_eq!(active.lock().unwrap().get("app-2"), Some(&1));
        drop(g3);
        assert!(active.lock().unwrap().is_empty());
    }
}
