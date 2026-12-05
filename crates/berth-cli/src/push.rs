use crate::{check_error, CliConfig};
use anyhow::{anyhow, Context, Result};
use berth_common::{
    normalize_oci_arch, normalize_oci_os, validate_app_name, validate_berth_image_name,
    validate_sha256_digest, AppView, BlobKind, BlobUploadChunkResponse, CheckBlobsRequest,
    CheckBlobsResponse, CompleteBlobUploadResponse, CreateImageManifestRequest,
    CreateImageManifestResponse, NodeView, StartBlobUploadRequest, StartBlobUploadResponse,
    IMAGE_UPLOAD_CHUNK_BYTES, MAX_IMAGE_CONFIG_BYTES,
};
use flate2::read::MultiGzDecoder;
use flate2::write::GzDecoder;
use flate2::{Compression, GzBuilder};
use reqwest::Client;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

const MAX_METADATA_ENTRY_BYTES: u64 = 2 * 1024 * 1024;
const MAX_CONCURRENT_BLOB_UPLOADS: usize = 3;
const GZIP_MAGIC: [u8; 2] = [0x1f, 0x8b];
const ZSTD_MAGIC: [u8; 4] = [0x28, 0xb5, 0x2f, 0xfd];

#[derive(Debug, Clone)]
pub struct PushOptions {
    pub local_image: String,
    pub name_override: Option<String>,
    pub target_node: Option<String>,
    pub app_name: Option<String>,
    pub emit_stderr: bool,
}

#[derive(Debug, Clone)]
pub struct PushSummary {
    pub image_ref: String,
    pub logs: Vec<String>,
}

#[derive(Debug, Clone)]
pub(crate) struct LocalImageInspect {
    pub id: String,
    pub os: String,
    pub arch: String,
    pub size: u64,
    pub diff_ids: Vec<String>,
}

#[derive(Debug, Clone)]
struct ProcessedLayer {
    temp_path: PathBuf,
    compressed_digest: String,
    compressed_size: u64,
    diff_id: String,
    uncompressed_size: u64,
}

struct ExtractedImage {
    config_bytes: Vec<u8>,
    config_digest: String,
    os: String,
    arch: String,
    layers: Vec<ProcessedLayer>,
    uncompressed_size_bytes: u64,
}

struct ScopedTempDir(PathBuf);

impl ScopedTempDir {
    fn new() -> Result<Self> {
        let dir = std::env::temp_dir().join(format!("berth-push-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700));
        }
        Ok(Self(dir))
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for ScopedTempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct HashCounterWriter {
    hasher: Sha256,
    bytes: u64,
}

impl HashCounterWriter {
    fn new() -> Self {
        Self {
            hasher: Sha256::new(),
            bytes: 0,
        }
    }

    fn finish(self) -> (String, u64) {
        (
            format!("sha256:{}", hex::encode(self.hasher.finalize())),
            self.bytes,
        )
    }
}

impl Write for HashCounterWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.hasher.update(buf);
        self.bytes = self.bytes.saturating_add(buf.len() as u64);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

struct TeeHashFileWriter {
    file: File,
    hasher: Sha256,
    bytes: u64,
}

impl TeeHashFileWriter {
    fn new(file: File) -> Self {
        Self {
            file,
            hasher: Sha256::new(),
            bytes: 0,
        }
    }

    fn finish(mut self) -> io::Result<(String, u64)> {
        self.file.flush()?;
        Ok((
            format!("sha256:{}", hex::encode(self.hasher.finalize())),
            self.bytes,
        ))
    }
}

impl Write for TeeHashFileWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.file.write_all(buf)?;
        self.hasher.update(buf);
        self.bytes = self.bytes.saturating_add(buf.len() as u64);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

fn emit_log(logs: &mut Vec<String>, emit_stderr: bool, line: String) {
    if emit_stderr {
        eprintln!("{line}");
    }
    logs.push(line);
}

pub(crate) fn format_bytes(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    let b = bytes as f64;
    if b >= GIB {
        format!("{:.1} GiB", b / GIB)
    } else if b >= MIB {
        format!("{:.1} MiB", b / MIB)
    } else if b >= KIB {
        format!("{:.1} KiB", b / KIB)
    } else {
        format!("{bytes} B")
    }
}

/// Derives a clean default Berth image name (`validate_berth_image_name`) from a local Docker image ref.
pub(crate) fn derive_berth_image_name(raw: &str) -> String {
    let trimmed = raw.trim();
    let without_digest = trimmed.split('@').next().unwrap_or(trimmed);
    let last_segment = without_digest.rsplit('/').next().unwrap_or(without_digest);
    let without_tag = last_segment.split(':').next().unwrap_or(last_segment);

    let mut sanitized: String = without_tag
        .to_ascii_lowercase()
        .chars()
        .map(|c| {
            if c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '-'
            }
        })
        .collect();

    while sanitized.contains("..") {
        sanitized = sanitized.replace("..", ".");
    }
    let stripped = sanitized.trim_start_matches(|c: char| !c.is_ascii_alphanumeric());
    let truncated: String = stripped.chars().take(63).collect();

    validate_berth_image_name(&truncated).unwrap_or_else(|_| "app".to_string())
}

fn normalize_digest(raw: &str) -> Result<String> {
    let trimmed = raw.trim().to_ascii_lowercase();
    let candidate = if trimmed.starts_with("sha256:") {
        trimmed
    } else if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        format!("sha256:{trimmed}")
    } else {
        trimmed
    };
    validate_sha256_digest(&candidate)
        .map(|d| d.to_string())
        .map_err(|e| anyhow!("{e}"))
}

#[derive(Deserialize)]
struct DockerInspectEntry {
    #[serde(rename = "Id")]
    id: String,
    #[serde(rename = "Os", default)]
    os: String,
    #[serde(rename = "Architecture", default)]
    architecture: String,
    #[serde(rename = "Size", default)]
    size: u64,
    #[serde(rename = "RootFS", default)]
    rootfs: DockerInspectRootFs,
}

#[derive(Default, Deserialize)]
struct DockerInspectRootFs {
    #[serde(rename = "Layers", default)]
    layers: Vec<String>,
}

pub(crate) fn parse_docker_inspect_output(
    stdout: &[u8],
    local_image: &str,
) -> Result<LocalImageInspect> {
    let entries: Vec<DockerInspectEntry> = serde_json::from_slice(stdout).with_context(|| {
        format!("Failed to parse `docker image inspect` output for '{local_image}'")
    })?;
    let entry = entries
        .into_iter()
        .next()
        .ok_or_else(|| anyhow!("Local image '{local_image}' not found in Docker daemon."))?;

    let id = normalize_digest(&entry.id)?;
    let os = normalize_oci_os(&entry.os);
    let arch = normalize_oci_arch(&entry.architecture);

    if os != "linux" {
        return Err(anyhow!(
            "Local image '{local_image}' targets OS '{os}', but Berth compute servers run Linux containers. Rebuild with: docker build --platform linux/amd64 -t {local_image} ."
        ));
    }

    let mut diff_ids = Vec::with_capacity(entry.rootfs.layers.len());
    for raw_layer in entry.rootfs.layers {
        diff_ids.push(normalize_digest(&raw_layer)?);
    }
    if diff_ids.is_empty() {
        return Err(anyhow!(
            "Local image '{local_image}' has no filesystem layers and cannot be pushed."
        ));
    }

    Ok(LocalImageInspect {
        id,
        os,
        arch,
        size: entry.size,
        diff_ids,
    })
}

async fn inspect_local_docker_image(local_image: &str) -> Result<LocalImageInspect> {
    let img = local_image.to_string();
    let output = tokio::task::spawn_blocking(move || {
        Command::new("docker")
            .args(["image", "inspect", &img])
            .stdin(Stdio::null())
            .output()
    })
    .await
    .context("Failed to join docker image inspect task")?
    .map_err(|e| {
        if e.kind() == io::ErrorKind::NotFound {
            anyhow!("Docker CLI ('docker') was not found in PATH. Install Docker Desktop / Docker Engine to push local images.")
        } else {
            anyhow!("Failed to run `docker image inspect`: {e}")
        }
    })?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return Err(anyhow!(
            "Local image '{local_image}' not found in local Docker daemon ({stderr}). Build it first with: docker build -t {local_image} ."
        ));
    }

    parse_docker_inspect_output(&output.stdout, local_image)
}

fn node_platform(node: &NodeView) -> (String, String) {
    let os = if node.os.trim().is_empty() {
        "linux".to_string()
    } else {
        normalize_oci_os(&node.os)
    };
    let arch = if node.arch.trim().is_empty() {
        "amd64".to_string()
    } else {
        normalize_oci_arch(&node.arch)
    };
    (os, arch)
}

fn check_single_node_compat(
    local_image: &str,
    inspect: &LocalImageInspect,
    node: &NodeView,
) -> Result<()> {
    let (node_os, node_arch) = node_platform(node);
    if inspect.os != node_os || inspect.arch != node_arch {
        return Err(anyhow!(
            "Local image '{local_image}' is {}/{}, but server '{}' is {}/{}. Rebuild with: docker build --platform {}/{} -t {} .",
            inspect.os,
            inspect.arch,
            node.name,
            node_os,
            node_arch,
            node_os,
            node_arch,
            local_image
        ));
    }
    if node.max_image_size_mb > 0 {
        let max_bytes = node.max_image_size_mb.saturating_mul(1024 * 1024);
        if inspect.size > max_bytes {
            return Err(anyhow!(
                "Local image '{local_image}' is {} uncompressed, exceeding server '{}' max_image_size_mb ({} MiB). Shrink the image or raise --max-image-size-mb on berth-node.",
                format_bytes(inspect.size),
                node.name,
                node.max_image_size_mb
            ));
        }
    }
    Ok(())
}

/// Validates a local image's platform & size against either an explicit/app-pinned target server
/// or the set of available online servers BEFORE running `docker save`.
pub(crate) fn preflight_against_nodes(
    local_image: &str,
    inspect: &LocalImageInspect,
    explicit_node: Option<&str>,
    existing_app_node_id: Option<&str>,
    nodes: &[NodeView],
) -> Result<Option<NodeView>> {
    if let Some(target) = explicit_node.map(str::trim).filter(|s| !s.is_empty()) {
        let node = nodes
            .iter()
            .find(|n| n.name == target || n.id == target)
            .ok_or_else(|| anyhow!("Server '{target}' not found."))?;
        if !node.accepting_deploys {
            return Err(anyhow!(
                "Server '{}' is paused (drain mode) by the node operator.",
                node.name
            ));
        }
        check_single_node_compat(local_image, inspect, node)?;
        return Ok(Some(node.clone()));
    }

    if let Some(app_node_id) = existing_app_node_id {
        if let Some(node) = nodes
            .iter()
            .find(|n| n.id == app_node_id || n.name == app_node_id)
        {
            if !node.accepting_deploys {
                return Err(anyhow!(
                    "Server '{}' is paused (drain mode) by the node operator.",
                    node.name
                ));
            }
            check_single_node_compat(local_image, inspect, node)?;
            return Ok(Some(node.clone()));
        }
    }

    let online: Vec<&NodeView> = nodes.iter().filter(|n| n.online).collect();
    if online.is_empty() {
        return Ok(None);
    }

    let accepting: Vec<&NodeView> = online
        .iter()
        .copied()
        .filter(|n| n.accepting_deploys)
        .collect();
    if accepting.is_empty() {
        return Err(anyhow!(
            "All online servers are currently paused (drain mode) by their node operators."
        ));
    }

    let arch_matching: Vec<&NodeView> = accepting
        .iter()
        .copied()
        .filter(|n| {
            let (nos, narch) = node_platform(n);
            nos == inspect.os && narch == inspect.arch
        })
        .collect();

    if arch_matching.is_empty() {
        let first = accepting[0];
        check_single_node_compat(local_image, inspect, first)?;
        unreachable!();
    }

    let size_fitting = arch_matching.iter().copied().find(|n| {
        n.max_image_size_mb == 0 || inspect.size <= n.max_image_size_mb.saturating_mul(1024 * 1024)
    });
    match size_fitting {
        Some(node) => Ok(Some(node.clone())),
        None => {
            check_single_node_compat(local_image, inspect, arch_matching[0])?;
            unreachable!();
        }
    }
}

async fn resolve_nodes_for_preflight(
    http: &Client,
    cfg: &CliConfig,
    app_name: Option<&str>,
    explicit_node: Option<&str>,
) -> Result<(Vec<NodeView>, Option<String>)> {
    let validated_app = match app_name {
        Some(raw) => Some(validate_app_name(raw).map_err(|e| anyhow!("{e}"))?),
        None => None,
    };

    let nodes: Vec<NodeView> = check_error(
        http.get(format!("{}/api/v1/nodes", cfg.url))
            .bearer_auth(&cfg.token)
            .send()
            .await
            .context("Failed to query Berth servers")?,
    )
    .await?
    .json()
    .await?;

    let mut existing_app_node_id = None;
    if explicit_node.is_none() {
        if let Some(app) = validated_app {
            let resp = http
                .get(format!("{}/api/v1/apps/{app}", cfg.url))
                .bearer_auth(&cfg.token)
                .send()
                .await;
            if let Ok(r) = resp {
                if r.status().is_success() {
                    if let Ok(view) = r.json::<AppView>().await {
                        existing_app_node_id = Some(view.node_id);
                    }
                }
            }
        }
    }

    Ok((nodes, existing_app_node_id))
}

fn normalize_tar_path(path: &Path) -> String {
    let mut parts: Vec<String> = Vec::new();
    for comp in path.components() {
        match comp {
            Component::CurDir | Component::RootDir | Component::Prefix(_) => {}
            Component::ParentDir => {
                parts.pop();
            }
            Component::Normal(os) => {
                parts.push(os.to_string_lossy().into_owned());
            }
        }
    }
    parts.join("/")
}

fn normalize_tar_str(raw: &str) -> String {
    normalize_tar_path(Path::new(raw))
}

fn resolve_relative_link(entry_path: &str, link_target: &Path) -> String {
    if link_target.is_absolute() {
        return normalize_tar_path(link_target);
    }
    let parent = Path::new(entry_path)
        .parent()
        .unwrap_or_else(|| Path::new(""));
    normalize_tar_path(&parent.join(link_target))
}

fn resolve_link_chain(links: &HashMap<String, String>, start: &str) -> String {
    let mut cur = start.to_string();
    for _ in 0..16 {
        let Some(next) = links.get(&cur) else {
            break;
        };
        cur = next.clone();
    }
    cur
}

fn process_layer_reader<R: Read>(mut reader: R, temp_path: PathBuf) -> Result<ProcessedLayer> {
    let mut probe = [0u8; 4];
    let mut probe_len = 0;
    while probe_len < probe.len() {
        let n = reader.read(&mut probe[probe_len..])?;
        if n == 0 {
            break;
        }
        probe_len += n;
    }
    let first_bytes = &probe[..probe_len];

    if first_bytes.len() >= 4 && first_bytes[..4] == ZSTD_MAGIC {
        return Err(anyhow!(
            "Local image layer uses zstd compression, which is unsupported for Berth local push. Rebuild with standard Docker output (gzip/tar)."
        ));
    }

    let is_gzip = first_bytes.len() >= 2 && first_bytes[..2] == GZIP_MAGIC;
    let file = File::create(&temp_path)
        .with_context(|| format!("Failed to create temp layer file {}", temp_path.display()))?;

    if is_gzip {
        let mut raw_writer = TeeHashFileWriter::new(file);
        let mut decoder = GzDecoder::new(HashCounterWriter::new());
        let mut multi_member = false;

        let mut feed_gzip = |chunk: &[u8]| -> io::Result<()> {
            raw_writer.write_all(chunk)?;
            if !multi_member {
                let mut rem = chunk;
                while !rem.is_empty() {
                    let n = decoder.write(rem)?;
                    if n == 0 {
                        // Multi-member gzip stream hit trailer boundary before EOF; finish via MultiGzDecoder.
                        multi_member = true;
                        break;
                    }
                    rem = &rem[n..];
                }
            }
            Ok(())
        };

        if !first_bytes.is_empty() {
            feed_gzip(first_bytes)?;
        }
        let mut buf = [0u8; 64 * 1024];
        loop {
            let n = reader.read(&mut buf)?;
            if n == 0 {
                break;
            }
            feed_gzip(&buf[..n])?;
        }

        let (compressed_digest, compressed_size) = raw_writer.finish()?;
        let (diff_id, uncompressed_size) = if !multi_member {
            let inner = decoder.finish()?;
            inner.finish()
        } else {
            drop(decoder);
            let reopened = File::open(&temp_path)?;
            let mut dec = MultiGzDecoder::new(reopened);
            let mut counter = HashCounterWriter::new();
            io::copy(&mut dec, &mut counter)?;
            counter.finish()
        };

        Ok(ProcessedLayer {
            temp_path,
            compressed_digest,
            compressed_size,
            diff_id,
            uncompressed_size,
        })
    } else {
        // Classic uncompressed tar layer: compute diff_id while compressing deterministically (mtime=0, level=2).
        let mut diff_counter = HashCounterWriter::new();
        let mut gz = GzBuilder::new()
            .mtime(0)
            .write(TeeHashFileWriter::new(file), Compression::new(2));

        if !first_bytes.is_empty() {
            diff_counter.write_all(first_bytes)?;
            gz.write_all(first_bytes)?;
        }
        let mut buf = [0u8; 64 * 1024];
        loop {
            let n = reader.read(&mut buf)?;
            if n == 0 {
                break;
            }
            diff_counter.write_all(&buf[..n])?;
            gz.write_all(&buf[..n])?;
        }

        let raw_writer = gz.finish()?;
        let (compressed_digest, compressed_size) = raw_writer.finish()?;
        let (diff_id, uncompressed_size) = diff_counter.finish();

        Ok(ProcessedLayer {
            temp_path,
            compressed_digest,
            compressed_size,
            diff_id,
            uncompressed_size,
        })
    }
}

#[derive(Deserialize)]
struct DockerManifestEntry {
    #[serde(rename = "Config")]
    config: String,
    #[serde(rename = "Layers")]
    layers: Vec<String>,
}

#[derive(Deserialize)]
struct OciPlatform {
    #[serde(default)]
    os: String,
    #[serde(default)]
    architecture: String,
}

#[derive(Deserialize)]
struct OciDescriptor {
    #[serde(rename = "mediaType", default)]
    media_type: String,
    digest: String,
    #[serde(default)]
    platform: Option<OciPlatform>,
    #[serde(default)]
    annotations: HashMap<String, String>,
}

#[derive(Deserialize)]
struct OciIndex {
    manifests: Vec<OciDescriptor>,
}

#[derive(Deserialize)]
struct OciImageManifest {
    config: OciDescriptor,
    layers: Vec<OciDescriptor>,
}

#[derive(Deserialize)]
struct OciConfigDoc {
    #[serde(default)]
    os: String,
    #[serde(default)]
    architecture: String,
    #[serde(default)]
    rootfs: OciConfigRootFs,
}

#[derive(Default, Deserialize)]
struct OciConfigRootFs {
    #[serde(default)]
    diff_ids: Vec<String>,
}

fn digest_to_blob_path(digest: &str) -> Result<String> {
    let clean = normalize_digest(digest)?;
    let hex = clean
        .strip_prefix("sha256:")
        .ok_or_else(|| anyhow!("Unsupported digest algorithm '{clean}'"))?;
    Ok(format!("blobs/sha256/{hex}"))
}

fn is_attestation_descriptor(desc: &OciDescriptor) -> bool {
    if desc
        .annotations
        .get("vnd.docker.reference.type")
        .is_some_and(|v| v == "attestation-manifest")
    {
        return true;
    }
    desc.platform.as_ref().is_some_and(|p| {
        p.os.eq_ignore_ascii_case("unknown") || p.architecture.eq_ignore_ascii_case("unknown")
    })
}

fn resolve_oci_manifest_from_index(
    index_bytes: &[u8],
    small_json: &HashMap<String, Vec<u8>>,
    links: &HashMap<String, String>,
    expected_arch: &str,
    depth: usize,
) -> Result<OciImageManifest> {
    if depth > 4 {
        return Err(anyhow!("OCI index nesting depth exceeded."));
    }
    let index: OciIndex = serde_json::from_slice(index_bytes)
        .context("Failed to parse OCI index.json from saved image")?;
    let candidates: Vec<&OciDescriptor> = index
        .manifests
        .iter()
        .filter(|d| !is_attestation_descriptor(d))
        .collect();
    if candidates.is_empty() {
        return Err(anyhow!("OCI index contains no runnable image manifests."));
    }

    let chosen = candidates
        .iter()
        .copied()
        .find(|d| {
            d.platform.as_ref().is_some_and(|p| {
                normalize_oci_os(&p.os) == "linux"
                    && normalize_oci_arch(&p.architecture) == expected_arch
            })
        })
        .or_else(|| {
            candidates.iter().copied().find(|d| {
                d.platform
                    .as_ref()
                    .is_some_and(|p| normalize_oci_os(&p.os) == "linux")
            })
        })
        .unwrap_or(candidates[0]);

    let blob_path = resolve_link_chain(links, &digest_to_blob_path(&chosen.digest)?);
    let raw = small_json.get(&blob_path).ok_or_else(|| {
        anyhow!(
            "OCI manifest blob '{}' missing from saved archive.",
            blob_path
        )
    })?;

    let is_nested_index = chosen.media_type.contains("image.index")
        || chosen.media_type.contains("manifest.list")
        || serde_json::from_slice::<OciIndex>(raw)
            .map(|idx| !idx.manifests.is_empty())
            .unwrap_or(false);
    if is_nested_index {
        return resolve_oci_manifest_from_index(raw, small_json, links, expected_arch, depth + 1);
    }

    serde_json::from_slice::<OciImageManifest>(raw)
        .with_context(|| format!("Failed to parse OCI image manifest '{}'", chosen.digest))
}

fn looks_like_json_doc(bytes: &[u8]) -> bool {
    let trimmed = bytes.iter().copied().find(|b| !b.is_ascii_whitespace());
    matches!(trimmed, Some(b'{') | Some(b'['))
        && serde_json::from_slice::<serde_json::Value>(bytes).is_ok()
}

fn extract_image_from_tar<R: Read>(
    reader: R,
    temp_dir: &Path,
    expected_arch: &str,
) -> Result<ExtractedImage> {
    let mut archive = tar::Archive::new(reader);
    let mut small_json: HashMap<String, Vec<u8>> = HashMap::new();
    let mut processed_layers: HashMap<String, ProcessedLayer> = HashMap::new();
    let mut links: HashMap<String, String> = HashMap::new();
    let mut layer_seq: usize = 0;

    for entry_res in archive
        .entries()
        .context("Failed to read tar stream from `docker save`")?
    {
        let mut entry = entry_res.context("Failed to read tar entry from `docker save`")?;
        let raw_path = entry.path()?.into_owned();
        let norm_path = normalize_tar_path(&raw_path);
        if norm_path.is_empty() {
            continue;
        }

        let entry_type = entry.header().entry_type();
        if entry_type.is_symlink() || entry_type.is_hard_link() {
            if let Ok(Some(target)) = entry.link_name() {
                let resolved = if entry_type.is_hard_link() {
                    normalize_tar_path(&target)
                } else {
                    resolve_relative_link(&norm_path, &target)
                };
                links.insert(norm_path, resolved);
            }
            continue;
        }
        if !entry_type.is_file() {
            continue;
        }

        let entry_size = entry.size();
        if matches!(
            norm_path.as_str(),
            "manifest.json" | "index.json" | "oci-layout" | "repositories"
        ) {
            if entry_size > MAX_METADATA_ENTRY_BYTES {
                return Err(anyhow!(
                    "Saved image metadata '{}' exceeds {} bytes.",
                    norm_path,
                    MAX_METADATA_ENTRY_BYTES
                ));
            }
            let mut buf = Vec::with_capacity(entry_size as usize);
            entry.read_to_end(&mut buf)?;
            small_json.insert(norm_path, buf);
            continue;
        }

        if entry_size <= MAX_METADATA_ENTRY_BYTES {
            let mut buf = Vec::with_capacity(entry_size as usize);
            entry.read_to_end(&mut buf)?;
            if looks_like_json_doc(&buf) {
                small_json.insert(norm_path, buf);
            } else {
                layer_seq += 1;
                let temp_path = temp_dir.join(format!("layer-{layer_seq}.tar.gz"));
                let layer = process_layer_reader(&buf[..], temp_path)?;
                processed_layers.insert(norm_path, layer);
            }
        } else {
            layer_seq += 1;
            let temp_path = temp_dir.join(format!("layer-{layer_seq}.tar.gz"));
            let layer = process_layer_reader(entry, temp_path)?;
            processed_layers.insert(norm_path, layer);
        }
    }

    // Prefer Docker `manifest.json` when present; fall back to OCI `index.json`.
    let (config_bytes, ordered_layer_paths): (Vec<u8>, Vec<String>) = if let Some(manifest_raw) =
        small_json.get("manifest.json")
    {
        let entries: Vec<DockerManifestEntry> = serde_json::from_slice(manifest_raw)
            .context("Failed to parse manifest.json in saved image")?;
        if entries.is_empty() {
            return Err(anyhow!("manifest.json in saved image is empty."));
        }
        let chosen = entries
            .iter()
            .find(|e| {
                let cfg_path = resolve_link_chain(&links, &normalize_tar_str(&e.config));
                small_json
                    .get(&cfg_path)
                    .and_then(|b| serde_json::from_slice::<OciConfigDoc>(b).ok())
                    .is_some_and(|c| {
                        normalize_oci_os(&c.os) == "linux"
                            && normalize_oci_arch(&c.architecture) == expected_arch
                    })
            })
            .unwrap_or(&entries[0]);

        let cfg_path = resolve_link_chain(&links, &normalize_tar_str(&chosen.config));
        let cfg_bytes = small_json
            .get(&cfg_path)
            .ok_or_else(|| anyhow!("Image config '{cfg_path}' missing from saved archive."))?
            .clone();
        let layer_paths = chosen
            .layers
            .iter()
            .map(|p| resolve_link_chain(&links, &normalize_tar_str(p)))
            .collect();
        (cfg_bytes, layer_paths)
    } else if let Some(index_raw) = small_json.get("index.json") {
        let manifest =
            resolve_oci_manifest_from_index(index_raw, &small_json, &links, expected_arch, 0)?;
        let cfg_path = resolve_link_chain(&links, &digest_to_blob_path(&manifest.config.digest)?);
        let cfg_bytes = small_json
            .get(&cfg_path)
            .ok_or_else(|| anyhow!("OCI image config '{cfg_path}' missing from saved archive."))?
            .clone();
        let mut layer_paths = Vec::with_capacity(manifest.layers.len());
        for desc in &manifest.layers {
            let p = resolve_link_chain(&links, &digest_to_blob_path(&desc.digest)?);
            layer_paths.push(p);
        }
        (cfg_bytes, layer_paths)
    } else {
        return Err(anyhow!(
            "Saved image archive contains neither manifest.json nor index.json."
        ));
    };

    if config_bytes.len() > MAX_IMAGE_CONFIG_BYTES {
        return Err(anyhow!(
            "Image config blob is {} bytes (exceeds {} byte limit).",
            config_bytes.len(),
            MAX_IMAGE_CONFIG_BYTES
        ));
    }

    let config_doc: OciConfigDoc = serde_json::from_slice(&config_bytes)
        .context("Saved image config blob is not valid OCI config JSON")?;
    let os = normalize_oci_os(&config_doc.os);
    let arch = normalize_oci_arch(&config_doc.architecture);
    if os != "linux" {
        return Err(anyhow!(
            "Saved image config targets OS '{os}', but Berth requires Linux images."
        ));
    }
    if ordered_layer_paths.is_empty() {
        return Err(anyhow!("Saved image contains no layers."));
    }

    let config_digest = format!("sha256:{}", hex::encode(Sha256::digest(&config_bytes)));
    let mut layers = Vec::with_capacity(ordered_layer_paths.len());
    let mut uncompressed_size_bytes: u64 = 0;

    for (idx, path) in ordered_layer_paths.iter().enumerate() {
        let layer = processed_layers
            .get(path)
            .ok_or_else(|| anyhow!("Layer '{}' missing from saved image archive.", path))?
            .clone();
        if let Some(expected_diff) = config_doc.rootfs.diff_ids.get(idx) {
            if let Ok(norm_expected) = normalize_digest(expected_diff) {
                if norm_expected != layer.diff_id {
                    return Err(anyhow!(
                        "Layer #{} diff_id mismatch (config expects {}, tar produced {}).",
                        idx + 1,
                        norm_expected,
                        layer.diff_id
                    ));
                }
            }
        }
        uncompressed_size_bytes = uncompressed_size_bytes.saturating_add(layer.uncompressed_size);
        layers.push(layer);
    }

    Ok(ExtractedImage {
        config_bytes,
        config_digest,
        os,
        arch,
        layers,
        uncompressed_size_bytes,
    })
}

async fn save_and_extract_local_image(
    local_image: &str,
    temp_dir: &Path,
    expected_arch: &str,
) -> Result<ExtractedImage> {
    let img = local_image.to_string();
    let dir = temp_dir.to_path_buf();
    let arch = expected_arch.to_string();

    tokio::task::spawn_blocking(move || {
        let mut child = Command::new("docker")
            .args(["save", &img])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| {
                if e.kind() == io::ErrorKind::NotFound {
                    anyhow!("Docker CLI ('docker') was not found in PATH.")
                } else {
                    anyhow!("Failed to run `docker save {img}`: {e}")
                }
            })?;

        let mut stdout = child
            .stdout
            .take()
            .ok_or_else(|| anyhow!("Failed to capture stdout of `docker save`"))?;
        let stderr = child.stderr.take();

        let stderr_thread = std::thread::spawn(move || {
            let mut err_buf = Vec::new();
            if let Some(se) = stderr {
                let _ = se.take(64 * 1024).read_to_end(&mut err_buf);
            }
            String::from_utf8_lossy(&err_buf).trim().to_string()
        });

        let extract_res = extract_image_from_tar(&mut stdout, &dir, &arch);
        if extract_res.is_ok() {
            // Drain trailing tar blocking-factor padding so `docker save` exits cleanly without SIGPIPE.
            let _ = io::copy(&mut stdout, &mut io::sink());
        }
        drop(stdout);
        let status = child.wait();
        let stderr_text = stderr_thread.join().unwrap_or_default();

        match (extract_res, status) {
            (Ok(extracted), Ok(st)) if st.success() => Ok(extracted),
            (Err(e), Ok(st)) if !st.success() && !stderr_text.is_empty() => {
                Err(anyhow!("`docker save {img}` failed: {stderr_text} ({e})"))
            }
            (Ok(_), Ok(st)) => Err(anyhow!(
                "`docker save {img}` exited with {st}: {stderr_text}"
            )),
            (Err(e), _) => Err(e),
            (Ok(_), Err(e)) => Err(anyhow!("Failed waiting for `docker save {img}`: {e}")),
        }
    })
    .await
    .context("Failed to join `docker save` extraction task")?
}

enum BlobSource {
    Memory(Vec<u8>),
    File(PathBuf),
}

struct BlobUploadItem {
    digest: String,
    kind: BlobKind,
    total_size: u64,
    source: BlobSource,
}

async fn abort_upload_best_effort(http: &Client, cfg: &CliConfig, upload_id: &str) {
    let _ = http
        .delete(format!("{}/api/v1/images/uploads/{upload_id}", cfg.url))
        .bearer_auth(&cfg.token)
        .send()
        .await;
}

async fn upload_single_blob(
    http: &Client,
    cfg: &CliConfig,
    item: BlobUploadItem,
    max_chunk_bytes: usize,
) -> Result<u64> {
    if item.total_size == 0 {
        return Err(anyhow!("Refusing to upload empty blob '{}'.", item.digest));
    }

    let start_resp: StartBlobUploadResponse = check_error(
        http.post(format!("{}/api/v1/images/uploads", cfg.url))
            .bearer_auth(&cfg.token)
            .json(&StartBlobUploadRequest {
                digest: item.digest.clone(),
                kind: item.kind,
                total_size: item.total_size,
            })
            .send()
            .await
            .with_context(|| format!("Failed to start upload for {}", item.digest))?,
    )
    .await?
    .json()
    .await?;

    let upload_id = start_resp.upload_id;
    let chunk_size = usize::try_from(start_resp.max_chunk_bytes)
        .unwrap_or(max_chunk_bytes)
        .clamp(1, max_chunk_bytes);

    let upload_result: Result<()> = async {
        let mut offset = start_resp.offset;
        match &item.source {
            BlobSource::Memory(bytes) => {
                while offset < item.total_size {
                    let start = offset as usize;
                    let end = (start + chunk_size).min(bytes.len());
                    let chunk = bytes[start..end].to_vec();
                    let expected_next = offset + chunk.len() as u64;
                    let patch_resp: BlobUploadChunkResponse = check_error(
                        http.patch(format!("{}/api/v1/images/uploads/{upload_id}", cfg.url))
                            .bearer_auth(&cfg.token)
                            .header("X-Berth-Offset", offset.to_string())
                            .header(reqwest::header::CONTENT_TYPE, "application/octet-stream")
                            .body(chunk)
                            .send()
                            .await?,
                    )
                    .await?
                    .json()
                    .await?;
                    if patch_resp.offset != expected_next {
                        return Err(anyhow!(
                            "Hub returned unexpected upload offset {} (expected {}) for {}.",
                            patch_resp.offset,
                            expected_next,
                            item.digest
                        ));
                    }
                    offset = patch_resp.offset;
                }
            }
            BlobSource::File(path) => {
                use tokio::io::{AsyncReadExt, AsyncSeekExt};
                let mut file = tokio::fs::File::open(path)
                    .await
                    .with_context(|| format!("Failed to open temp blob {}", path.display()))?;
                if offset > 0 {
                    file.seek(io::SeekFrom::Start(offset)).await?;
                }
                while offset < item.total_size {
                    let remaining = (item.total_size - offset) as usize;
                    let to_read = remaining.min(chunk_size);
                    let mut buf = vec![0u8; to_read];
                    file.read_exact(&mut buf).await?;
                    let expected_next = offset + to_read as u64;
                    let patch_resp: BlobUploadChunkResponse = check_error(
                        http.patch(format!("{}/api/v1/images/uploads/{upload_id}", cfg.url))
                            .bearer_auth(&cfg.token)
                            .header("X-Berth-Offset", offset.to_string())
                            .header(reqwest::header::CONTENT_TYPE, "application/octet-stream")
                            .body(buf)
                            .send()
                            .await?,
                    )
                    .await?
                    .json()
                    .await?;
                    if patch_resp.offset != expected_next {
                        return Err(anyhow!(
                            "Hub returned unexpected upload offset {} (expected {}) for {}.",
                            patch_resp.offset,
                            expected_next,
                            item.digest
                        ));
                    }
                    offset = patch_resp.offset;
                }
            }
        }

        let complete: CompleteBlobUploadResponse = check_error(
            http.put(format!("{}/api/v1/images/uploads/{upload_id}", cfg.url))
                .bearer_auth(&cfg.token)
                .send()
                .await?,
        )
        .await?
        .json()
        .await?;
        if complete.digest != item.digest {
            return Err(anyhow!(
                "Hub completed blob digest mismatch: expected {}, got {}",
                item.digest,
                complete.digest
            ));
        }
        Ok(())
    }
    .await;

    if let Err(e) = upload_result {
        abort_upload_best_effort(http, cfg, &upload_id).await;
        return Err(e);
    }

    Ok(item.total_size)
}

async fn upload_extracted_and_commit(
    http: &Client,
    cfg: &CliConfig,
    image_name: &str,
    extracted: &ExtractedImage,
    emit_stderr: bool,
    logs: &mut Vec<String>,
) -> Result<PushSummary> {
    let mut unique_digests: Vec<String> = Vec::with_capacity(1 + extracted.layers.len());
    let mut seen: HashSet<String> = HashSet::new();
    seen.insert(extracted.config_digest.clone());
    unique_digests.push(extracted.config_digest.clone());
    for layer in &extracted.layers {
        if seen.insert(layer.compressed_digest.clone()) {
            unique_digests.push(layer.compressed_digest.clone());
        }
    }

    let check: CheckBlobsResponse = check_error(
        http.post(format!("{}/api/v1/images/blobs/check", cfg.url))
            .bearer_auth(&cfg.token)
            .json(&CheckBlobsRequest {
                digests: unique_digests,
                config_digest: Some(extracted.config_digest.clone()),
            })
            .send()
            .await
            .context("Failed to check Hub image blob cache")?,
    )
    .await?
    .json()
    .await?;

    if check.max_image_bytes > 0 && extracted.uncompressed_size_bytes > check.max_image_bytes {
        return Err(anyhow!(
            "Local image is {} uncompressed, exceeding Hub's max image size ({}).",
            format_bytes(extracted.uncompressed_size_bytes),
            format_bytes(check.max_image_bytes)
        ));
    }

    let missing_set: HashSet<String> = check.missing.into_iter().collect();
    let max_chunk_bytes = usize::try_from(check.max_chunk_bytes)
        .unwrap_or(IMAGE_UPLOAD_CHUNK_BYTES)
        .clamp(1, IMAGE_UPLOAD_CHUNK_BYTES);

    let total_layers = extracted.layers.len();
    let cached_layers = extracted
        .layers
        .iter()
        .filter(|l| !missing_set.contains(&l.compressed_digest))
        .count();

    let mut items: Vec<BlobUploadItem> = Vec::new();
    let mut queued: HashSet<String> = HashSet::new();
    if missing_set.contains(&extracted.config_digest)
        && queued.insert(extracted.config_digest.clone())
    {
        items.push(BlobUploadItem {
            digest: extracted.config_digest.clone(),
            kind: BlobKind::Config,
            total_size: extracted.config_bytes.len() as u64,
            source: BlobSource::Memory(extracted.config_bytes.clone()),
        });
    }
    let mut missing_layer_count = 0usize;
    let mut missing_layer_bytes = 0u64;
    for layer in &extracted.layers {
        if missing_set.contains(&layer.compressed_digest)
            && queued.insert(layer.compressed_digest.clone())
        {
            missing_layer_count += 1;
            missing_layer_bytes = missing_layer_bytes.saturating_add(layer.compressed_size);
            items.push(BlobUploadItem {
                digest: layer.compressed_digest.clone(),
                kind: BlobKind::Layer,
                total_size: layer.compressed_size,
                source: BlobSource::File(layer.temp_path.clone()),
            });
        }
    }

    if items.is_empty() {
        emit_log(
            logs,
            emit_stderr,
            format!(
                "==> Layer cache: {total_layers}/{total_layers} layers already on Hub; committing manifest..."
            ),
        );
    } else if missing_layer_count > 0 {
        emit_log(
            logs,
            emit_stderr,
            format!(
                "==> Layer cache: {cached_layers}/{total_layers} layers already on Hub; uploading {missing_layer_count} new layer(s) ({})...",
                format_bytes(missing_layer_bytes)
            ),
        );
    } else {
        emit_log(
            logs,
            emit_stderr,
            format!(
                "==> Layer cache: {total_layers}/{total_layers} layers already on Hub; uploading image config..."
            ),
        );
    }

    if !items.is_empty() {
        let sem = Arc::new(Semaphore::new(MAX_CONCURRENT_BLOB_UPLOADS));
        let mut join_set = JoinSet::new();
        for item in items {
            let permit = sem.clone().acquire_owned().await?;
            let http_c = http.clone();
            let cfg_c = CliConfig {
                url: cfg.url.clone(),
                token: cfg.token.clone(),
            };
            join_set.spawn(async move {
                let _permit = permit;
                upload_single_blob(&http_c, &cfg_c, item, max_chunk_bytes).await
            });
        }
        while let Some(res) = join_set.join_next().await {
            let _ = res.context("Blob upload task panicked")??;
        }
    }

    let layer_digests: Vec<String> = extracted
        .layers
        .iter()
        .map(|l| l.compressed_digest.clone())
        .collect();
    let created: CreateImageManifestResponse = check_error(
        http.post(format!("{}/api/v1/images/manifests", cfg.url))
            .bearer_auth(&cfg.token)
            .json(&CreateImageManifestRequest {
                name: image_name.to_string(),
                config_digest: extracted.config_digest.clone(),
                layers: layer_digests,
            })
            .send()
            .await
            .context("Failed to commit Berth image manifest")?,
    )
    .await?
    .json()
    .await?;

    emit_log(
        logs,
        emit_stderr,
        format!(
            "==> Pushed {} ({} compressed, {} uncompressed)",
            created.image_ref,
            format_bytes(created.compressed_size_bytes),
            format_bytes(created.uncompressed_size_bytes)
        ),
    );

    Ok(PushSummary {
        image_ref: created.image_ref,
        logs: logs.clone(),
    })
}

/// Pushes a local Docker image directly to Berth Hub's content-addressed image cache over standard HTTP(S),
/// returning a canonical `berth://<name>@sha256:<hex>` reference ready for `berth deploy`.
pub async fn push_local_image(
    http: &Client,
    cfg: &CliConfig,
    opts: PushOptions,
) -> Result<PushSummary> {
    let mut logs = Vec::new();
    let local_image = opts.local_image.trim();
    if local_image.is_empty() {
        return Err(anyhow!("Local image name cannot be empty."));
    }

    let image_name = match opts.name_override.as_deref() {
        Some(raw) => validate_berth_image_name(raw).map_err(|e| anyhow!("{e}"))?,
        None => derive_berth_image_name(local_image),
    };

    // Step 1: Fast preflight (<50ms via `docker image inspect`) + target server compatibility check.
    let inspect = inspect_local_docker_image(local_image).await?;
    let (nodes, existing_app_node_id) = resolve_nodes_for_preflight(
        http,
        cfg,
        opts.app_name.as_deref(),
        opts.target_node.as_deref(),
    )
    .await?;
    let matched_node = preflight_against_nodes(
        local_image,
        &inspect,
        opts.target_node.as_deref(),
        existing_app_node_id.as_deref(),
        &nodes,
    )?;

    if let Some(ref node) = matched_node {
        emit_log(
            &mut logs,
            opts.emit_stderr,
            format!(
                "==> Local image '{}' ({}/{}, {}) matches server '{}'",
                local_image,
                inspect.os,
                inspect.arch,
                format_bytes(inspect.size),
                node.name
            ),
        );
    }

    // Step 2: Ultra-fast `config_digest` cache check before running `docker save`.
    let pre_check: CheckBlobsResponse = check_error(
        http.post(format!("{}/api/v1/images/blobs/check", cfg.url))
            .bearer_auth(&cfg.token)
            .json(&CheckBlobsRequest {
                digests: vec![inspect.id.clone()],
                config_digest: Some(inspect.id.clone()),
            })
            .send()
            .await
            .context("Failed to check Hub image cache")?,
    )
    .await?
    .json()
    .await?;

    if pre_check.max_image_bytes > 0 && inspect.size > pre_check.max_image_bytes {
        return Err(anyhow!(
            "Local image '{}' is {} uncompressed, exceeding Hub's max image size ({}).",
            local_image,
            format_bytes(inspect.size),
            format_bytes(pre_check.max_image_bytes)
        ));
    }

    if let Some(existing) = pre_check.existing_manifest {
        if existing.name == image_name
            && normalize_oci_os(&existing.os) == inspect.os
            && normalize_oci_arch(&existing.arch) == inspect.arch
        {
            emit_log(
                &mut logs,
                opts.emit_stderr,
                format!(
                    "==> Image already cached on Hub as {} (0 B uploaded; skipped docker save)",
                    existing.image_ref
                ),
            );
            return Ok(PushSummary {
                image_ref: existing.image_ref,
                logs,
            });
        }
    }

    // Step 3: Stream `docker save` into scoped temp dir, handling both classic Docker & OCI layouts.
    emit_log(
        &mut logs,
        opts.emit_stderr,
        format!("==> Exporting local image '{local_image}' via docker save..."),
    );
    let temp_dir = ScopedTempDir::new()?;
    let extracted =
        save_and_extract_local_image(local_image, temp_dir.path(), &inspect.arch).await?;
    if extracted.os != inspect.os || extracted.arch != inspect.arch {
        return Err(anyhow!(
            "Saved image platform ({}/{}) does not match inspected platform ({}/{}).",
            extracted.os,
            extracted.arch,
            inspect.os,
            inspect.arch
        ));
    }
    if extracted.config_digest == inspect.id && extracted.layers.len() != inspect.diff_ids.len() {
        return Err(anyhow!(
            "Saved image layer count ({}) does not match inspected layer count ({}).",
            extracted.layers.len(),
            inspect.diff_ids.len()
        ));
    }

    // Step 4: Layer dedup + 16 MiB chunked upload + manifest commit.
    upload_extracted_and_commit(
        http,
        cfg,
        &image_name,
        &extracted,
        opts.emit_stderr,
        &mut logs,
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    fn sample_node(name: &str, arch: &str, max_mb: u64, online: bool) -> NodeView {
        NodeView {
            id: format!("id-{name}"),
            name: name.to_string(),
            region: "default".to_string(),
            online,
            tunnel_connected: online,
            configured_runtime: "runsc".to_string(),
            gvisor_available: true,
            runtime_enforced_sandbox: true,
            accepting_deploys: true,
            os: "linux".to_string(),
            arch: arch.to_string(),
            docker_version: "27.0.0".to_string(),
            total_memory_mb: 4096,
            used_memory_mb: 512,
            cpu_cores: 2,
            allowed_images: vec!["docker.io".into()],
            max_image_size_mb: max_mb,
            app_count: 0,
            last_seen_at: None,
            created_at: "2026-01-01T00:00:00Z".into(),
        }
    }

    fn append_tar_bytes(builder: &mut tar::Builder<Vec<u8>>, path: &str, data: &[u8]) {
        let mut header = tar::Header::new_gnu();
        header.set_size(data.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        builder.append_data(&mut header, path, data).unwrap();
    }

    fn build_fake_layer_tar(filename: &str, content: &[u8]) -> Vec<u8> {
        let mut b = tar::Builder::new(Vec::new());
        append_tar_bytes(&mut b, filename, content);
        b.into_inner().unwrap()
    }

    #[test]
    fn derive_berth_image_name_sanitizes_refs() {
        assert_eq!(derive_berth_image_name("my-app:dev"), "my-app");
        assert_eq!(
            derive_berth_image_name("ghcr.io/Org/My_API:v1.2.3"),
            "my_api"
        );
        assert_eq!(
            derive_berth_image_name("localhost:5000/team/web..svc@sha256:abc"),
            "web.svc"
        );
        assert_eq!(derive_berth_image_name("---___:latest"), "app");
    }

    #[test]
    fn preflight_rejects_arch_mismatch_with_rebuild_command_and_oversized_image() {
        let inspect = LocalImageInspect {
            id: format!("sha256:{}", "a".repeat(64)),
            os: "linux".into(),
            arch: "arm64".into(),
            size: 100 * 1024 * 1024,
            diff_ids: vec![format!("sha256:{}", "b".repeat(64))],
        };
        let nodes = vec![sample_node("prod-eu", "amd64", 1024, true)];

        let err = preflight_against_nodes("my-app:dev", &inspect, None, None, &nodes).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains(
            "Local image 'my-app:dev' is linux/arm64, but server 'prod-eu' is linux/amd64."
        ));
        assert!(msg.contains("docker build --platform linux/amd64 -t my-app:dev ."));

        let oversized = LocalImageInspect {
            arch: "amd64".into(),
            size: 2048 * 1024 * 1024,
            ..inspect
        };
        let size_err =
            preflight_against_nodes("my-app:dev", &oversized, Some("prod-eu"), None, &nodes)
                .unwrap_err();
        assert!(size_err
            .to_string()
            .contains("max_image_size_mb (1024 MiB)"));
    }

    #[test]
    fn preflight_skips_draining_nodes_and_rejects_explicit_draining_node() {
        let inspect = LocalImageInspect {
            id: format!("sha256:{}", "a".repeat(64)),
            os: "linux".into(),
            arch: "amd64".into(),
            size: 64 * 1024 * 1024,
            diff_ids: vec![format!("sha256:{}", "b".repeat(64))],
        };
        let mut draining = sample_node("node-a", "amd64", 1024, true);
        draining.accepting_deploys = false;
        let accepting = sample_node("node-b", "amd64", 1024, true);

        // Explicit draining target fails fast before docker save.
        let err = preflight_against_nodes(
            "my-app:dev",
            &inspect,
            Some("node-a"),
            None,
            &[draining.clone(), accepting.clone()],
        )
        .unwrap_err();
        assert!(err.to_string().contains("drain mode"));

        // Auto-select skips draining node and selects accepting node.
        let picked = preflight_against_nodes(
            "my-app:dev",
            &inspect,
            None,
            None,
            &[draining.clone(), accepting],
        )
        .unwrap()
        .unwrap();
        assert_eq!(picked.name, "node-b");

        // All online nodes draining fails fast with clear error.
        let all_drain_err =
            preflight_against_nodes("my-app:dev", &inspect, None, None, &[draining]).unwrap_err();
        assert!(all_drain_err.to_string().contains("drain mode"));
    }

    #[test]
    fn extract_classic_docker_save_compresses_deterministically_and_checks_diff_id() {
        let layer1_tar = build_fake_layer_tar("hello.txt", b"hello berth v1");
        let layer2_tar = build_fake_layer_tar("world.txt", b"second layer content");
        let diff1 = format!("sha256:{}", hex::encode(Sha256::digest(&layer1_tar)));
        let diff2 = format!("sha256:{}", hex::encode(Sha256::digest(&layer2_tar)));

        let config = json!({
            "os": "linux",
            "architecture": "amd64",
            "rootfs": { "type": "layers", "diff_ids": [diff1, diff2] }
        });
        let config_bytes = serde_json::to_vec(&config).unwrap();
        let cfg_hex = hex::encode(Sha256::digest(&config_bytes));
        let cfg_file = format!("{cfg_hex}.json");

        let manifest = json!([{
            "Config": cfg_file,
            "RepoTags": ["my-app:dev"],
            "Layers": ["aaa/layer.tar", "bbb/layer.tar"]
        }]);
        let manifest_bytes = serde_json::to_vec(&manifest).unwrap();

        let make_archive = || {
            let mut b = tar::Builder::new(Vec::new());
            // Put layers before manifest.json (matches classic `docker save` ordering).
            append_tar_bytes(&mut b, "aaa/layer.tar", &layer1_tar);
            append_tar_bytes(&mut b, "bbb/layer.tar", &layer2_tar);
            append_tar_bytes(&mut b, &cfg_file, &config_bytes);
            append_tar_bytes(&mut b, "manifest.json", &manifest_bytes);
            b.into_inner().unwrap()
        };

        let tmp1 = ScopedTempDir::new().unwrap();
        let ex1 = extract_image_from_tar(&make_archive()[..], tmp1.path(), "amd64").unwrap();
        let tmp2 = ScopedTempDir::new().unwrap();
        let ex2 = extract_image_from_tar(&make_archive()[..], tmp2.path(), "amd64").unwrap();

        assert_eq!(ex1.config_digest, format!("sha256:{cfg_hex}"));
        assert_eq!(ex1.os, "linux");
        assert_eq!(ex1.arch, "amd64");
        assert_eq!(ex1.layers.len(), 2);
        assert_eq!(ex1.layers[0].diff_id, diff1);
        assert_eq!(ex1.layers[1].diff_id, diff2);
        // Deterministic gzip ensures identical compressed digests across repeated saves!
        assert_eq!(
            ex1.layers[0].compressed_digest,
            ex2.layers[0].compressed_digest
        );
        assert_eq!(
            ex1.layers[1].compressed_digest,
            ex2.layers[1].compressed_digest
        );
        assert_eq!(
            ex1.uncompressed_size_bytes,
            (layer1_tar.len() + layer2_tar.len()) as u64
        );
    }

    #[test]
    fn extract_oci_layout_with_gzipped_layers_and_attestation_filtering() {
        let layer_tar = build_fake_layer_tar("app", b"binary payload");
        let diff_id = format!("sha256:{}", hex::encode(Sha256::digest(&layer_tar)));
        let mut gz = GzBuilder::new()
            .mtime(0)
            .write(Vec::new(), Compression::new(2));
        gz.write_all(&layer_tar).unwrap();
        let layer_gz = gz.finish().unwrap();
        let layer_gz_hex = hex::encode(Sha256::digest(&layer_gz));
        let layer_gz_digest = format!("sha256:{layer_gz_hex}");

        let config = json!({
            "os": "linux",
            "architecture": "arm64",
            "rootfs": { "type": "layers", "diff_ids": [diff_id] }
        });
        let config_bytes = serde_json::to_vec(&config).unwrap();
        let cfg_hex = hex::encode(Sha256::digest(&config_bytes));
        let cfg_digest = format!("sha256:{cfg_hex}");

        let oci_manifest = json!({
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "config": {
                "mediaType": "application/vnd.oci.image.config.v1+json",
                "digest": cfg_digest,
                "size": config_bytes.len()
            },
            "layers": [{
                "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
                "digest": layer_gz_digest,
                "size": layer_gz.len()
            }]
        });
        let oci_manifest_bytes = serde_json::to_vec(&oci_manifest).unwrap();
        let manifest_hex = hex::encode(Sha256::digest(&oci_manifest_bytes));
        let manifest_digest = format!("sha256:{manifest_hex}");

        let index = json!({
            "schemaVersion": 2,
            "manifests": [
                {
                    "mediaType": "application/vnd.oci.image.manifest.v1+json",
                    "digest": format!("sha256:{}", "0".repeat(64)),
                    "size": 10,
                    "platform": { "os": "unknown", "architecture": "unknown" },
                    "annotations": { "vnd.docker.reference.type": "attestation-manifest" }
                },
                {
                    "mediaType": "application/vnd.oci.image.manifest.v1+json",
                    "digest": manifest_digest,
                    "size": oci_manifest_bytes.len(),
                    "platform": { "os": "linux", "architecture": "arm64" }
                }
            ]
        });
        let index_bytes = serde_json::to_vec(&index).unwrap();

        let mut b = tar::Builder::new(Vec::new());
        append_tar_bytes(&mut b, "oci-layout", br#"{"imageLayoutVersion":"1.0.0"}"#);
        append_tar_bytes(&mut b, &format!("blobs/sha256/{layer_gz_hex}"), &layer_gz);
        append_tar_bytes(&mut b, &format!("blobs/sha256/{cfg_hex}"), &config_bytes);
        append_tar_bytes(
            &mut b,
            &format!("blobs/sha256/{manifest_hex}"),
            &oci_manifest_bytes,
        );
        append_tar_bytes(&mut b, "index.json", &index_bytes);
        let tar_bytes = b.into_inner().unwrap();

        let tmp = ScopedTempDir::new().unwrap();
        let ex = extract_image_from_tar(&tar_bytes[..], tmp.path(), "arm64").unwrap();
        assert_eq!(ex.arch, "arm64");
        assert_eq!(ex.config_digest, cfg_digest);
        assert_eq!(ex.layers.len(), 1);
        assert_eq!(ex.layers[0].compressed_digest, layer_gz_digest);
        assert_eq!(ex.layers[0].diff_id, diff_id);
    }

    #[test]
    fn extract_image_from_tar_leaves_trailing_padding_drainable() {
        let layer_tar = build_fake_layer_tar("hello.txt", b"sigpipe regression");
        let diff_id = format!("sha256:{}", hex::encode(Sha256::digest(&layer_tar)));
        let config = json!({
            "os": "linux",
            "architecture": "amd64",
            "rootfs": { "type": "layers", "diff_ids": [diff_id] }
        });
        let config_bytes = serde_json::to_vec(&config).unwrap();
        let cfg_hex = hex::encode(Sha256::digest(&config_bytes));
        let cfg_file = format!("{cfg_hex}.json");
        let manifest_bytes = serde_json::to_vec(&json!([{
            "Config": cfg_file,
            "RepoTags": ["pad-test:v1"],
            "Layers": ["aaa/layer.tar"]
        }]))
        .unwrap();

        let mut b = tar::Builder::new(Vec::new());
        append_tar_bytes(&mut b, "aaa/layer.tar", &layer_tar);
        append_tar_bytes(&mut b, &cfg_file, &config_bytes);
        append_tar_bytes(&mut b, "manifest.json", &manifest_bytes);
        let mut tar_bytes = b.into_inner().unwrap();
        // Append extra 8 KiB trailing zero padding (simulating tar blocking-factor padding after EOF).
        tar_bytes.extend(std::iter::repeat_n(0u8, 8192));

        let tmp = ScopedTempDir::new().unwrap();
        let mut cursor = io::Cursor::new(tar_bytes);
        let ex = extract_image_from_tar(&mut cursor, tmp.path(), "amd64").unwrap();
        assert_eq!(ex.layers.len(), 1);
        let drained = io::copy(&mut cursor, &mut io::sink()).unwrap();
        assert!(
            drained >= 8192,
            "expected trailing EOF padding bytes left to drain (got {drained})"
        );
    }

    #[tokio::test]
    async fn resolve_nodes_for_preflight_rejects_invalid_app_name_before_http() {
        let http = Client::new();
        let cfg = CliConfig {
            url: "http://127.0.0.1:1".into(),
            token: "bt_test".into(),
        };
        let err = resolve_nodes_for_preflight(&http, &cfg, Some("../etc"), None)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("App name"));
    }

    #[test]
    fn process_layer_rejects_zstd_compression_clearly() {
        let tmp = ScopedTempDir::new().unwrap();
        let fake_zstd = [0x28u8, 0xb5, 0x2f, 0xfd, 0x00, 0x01, 0x02];
        let err = process_layer_reader(&fake_zstd[..], tmp.path().join("z.tar.gz")).unwrap_err();
        assert!(err.to_string().contains("zstd"));
    }

    #[tokio::test]
    async fn chunked_upload_sends_offset_headers_and_commits_manifest() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let layer_tar = build_fake_layer_tar("big.txt", &[b'x'; 256]);
        let diff_id = format!("sha256:{}", hex::encode(Sha256::digest(&layer_tar)));
        let config = json!({
            "os": "linux",
            "architecture": "amd64",
            "rootfs": { "type": "layers", "diff_ids": [diff_id] }
        });
        let config_bytes = serde_json::to_vec(&config).unwrap();
        let cfg_hex = hex::encode(Sha256::digest(&config_bytes));
        let cfg_digest = format!("sha256:{cfg_hex}");

        let tmp = ScopedTempDir::new().unwrap();
        let layer_path = tmp.path().join("layer.tar.gz");
        let layer = process_layer_reader(&layer_tar[..], layer_path).unwrap();
        let layer_digest = layer.compressed_digest.clone();
        let layer_size = layer.compressed_size;
        let extracted = ExtractedImage {
            config_bytes: config_bytes.clone(),
            config_digest: cfg_digest.clone(),
            os: "linux".into(),
            arch: "amd64".into(),
            layers: vec![layer],
            uncompressed_size_bytes: layer_tar.len() as u64,
        };

        let expected_layer_digest = layer_digest.clone();
        let expected_cfg_digest = cfg_digest.clone();
        let server = tokio::spawn(async move {
            let mut patch_offsets: Vec<u64> = Vec::new();
            let mut uploaded_len: u64 = 0;

            loop {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut req_buf = Vec::new();
                let mut tmp_buf = [0u8; 4096];
                let header_end = loop {
                    let n = sock.read(&mut tmp_buf).await.unwrap();
                    if n == 0 {
                        break 0;
                    }
                    req_buf.extend_from_slice(&tmp_buf[..n]);
                    if let Some(pos) = req_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        break pos + 4;
                    }
                };
                if header_end == 0 {
                    break;
                }
                let head = String::from_utf8_lossy(&req_buf[..header_end]).to_string();
                let content_len: usize = head
                    .lines()
                    .find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        k.eq_ignore_ascii_case("content-length")
                            .then(|| v.trim().parse().ok())?
                    })
                    .unwrap_or(0);
                while req_buf.len() < header_end + content_len {
                    let n = sock.read(&mut tmp_buf).await.unwrap();
                    if n == 0 {
                        break;
                    }
                    req_buf.extend_from_slice(&tmp_buf[..n]);
                }
                let body = &req_buf[header_end..header_end + content_len];
                let first_line = head.lines().next().unwrap_or("");

                let (status, resp_json) = if first_line
                    .starts_with("POST /api/v1/images/blobs/check ")
                {
                    // Pretend config is cached and only the layer is missing, with 32-byte max chunks!
                    (
                        "200 OK",
                        json!({
                            "present": [expected_cfg_digest],
                            "missing": [expected_layer_digest],
                            "max_chunk_bytes": 32,
                            "max_image_bytes": 10 * 1024 * 1024
                        }),
                    )
                } else if first_line.starts_with("POST /api/v1/images/uploads ") {
                    (
                        "201 Created",
                        json!({
                            "upload_id": "up_1",
                            "offset": 0,
                            "max_chunk_bytes": 32
                        }),
                    )
                } else if first_line.starts_with("PATCH /api/v1/images/uploads/up_1 ") {
                    let off: u64 = head
                        .lines()
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            k.eq_ignore_ascii_case("x-berth-offset")
                                .then(|| v.trim().parse().ok())?
                        })
                        .unwrap();
                    assert_eq!(off, uploaded_len);
                    patch_offsets.push(off);
                    uploaded_len += body.len() as u64;
                    (
                        "200 OK",
                        json!({
                            "upload_id": "up_1",
                            "offset": uploaded_len
                        }),
                    )
                } else if first_line.starts_with("PUT /api/v1/images/uploads/up_1 ") {
                    assert_eq!(uploaded_len, layer_size);
                    (
                        "200 OK",
                        json!({
                            "digest": expected_layer_digest,
                            "kind": "layer",
                            "size_bytes": layer_size,
                            "diff_id": diff_id,
                            "uncompressed_size": 256
                        }),
                    )
                } else if first_line.starts_with("POST /api/v1/images/manifests ") {
                    let dig = format!("sha256:{}", "f".repeat(64));
                    let resp = (
                        "201 Created",
                        json!({
                            "image_ref": format!("berth://my-app@{dig}"),
                            "digest": dig,
                            "name": "my-app",
                            "os": "linux",
                            "arch": "amd64",
                            "compressed_size_bytes": layer_size,
                            "uncompressed_size_bytes": 256
                        }),
                    );
                    let payload = serde_json::to_string(&resp.1).unwrap();
                    let wire = format!(
                        "HTTP/1.1 {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        resp.0,
                        payload.len(),
                        payload
                    );
                    sock.write_all(wire.as_bytes()).await.unwrap();
                    break;
                } else {
                    panic!("Unexpected request: {first_line}");
                };

                let payload = serde_json::to_string(&resp_json).unwrap();
                let wire = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    payload.len(),
                    payload
                );
                sock.write_all(wire.as_bytes()).await.unwrap();
            }

            assert!(patch_offsets.len() >= 2, "Expected multiple chunks");
            assert_eq!(patch_offsets[0], 0);
        });

        let http = Client::new();
        let cfg = CliConfig {
            url: format!("http://{addr}"),
            token: "bt_test".into(),
        };
        let mut logs = Vec::new();
        let summary =
            upload_extracted_and_commit(&http, &cfg, "my-app", &extracted, false, &mut logs)
                .await
                .unwrap();

        server.await.unwrap();
        assert!(summary.image_ref.starts_with("berth://my-app@sha256:"));
        assert!(summary
            .logs
            .iter()
            .any(|l| l.contains("0/1 layers already on Hub; uploading 1 new layer(s)")));
        assert!(summary
            .logs
            .iter()
            .any(|l| l.contains("==> Pushed berth://my-app@sha256:")));
    }
}
