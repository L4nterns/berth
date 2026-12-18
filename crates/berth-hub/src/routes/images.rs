use crate::auth::{AuthContext, PeerAddr};
use crate::crypto::sha256_hex;
use crate::db::{now_iso, ImageBlobRecord, ImageManifestRecord};
use crate::routes::nodes::authenticate_node_bearer;
use crate::state::{
    blob_file_path, ApiErr, ApiResult, AppState, BoundedSha256Writer, UploadReserveRequest,
    UploadSession, BLOB_GRACE_PERIOD_SECS, MAX_DANGLING_BLOB_BYTES_PER_OWNER,
    MAX_GLOBAL_UPLOAD_SESSIONS, MAX_OWNER_UPLOAD_SESSIONS,
};
use axum::body::{Body, Bytes};
use axum::extract::{Extension, Path, State};
use axum::http::{header, HeaderMap, Method, Response, StatusCode};
use axum::response::IntoResponse;
use axum::Json;
use berth_common::{
    normalize_oci_arch, normalize_oci_os, validate_berth_image_name, validate_sha256_digest,
    AccessLevel, BlobKind, BlobUploadChunkResponse, CheckBlobsRequest, CheckBlobsResponse,
    CompleteBlobUploadResponse, CreateImageManifestRequest, CreateImageManifestResponse,
    ExistingImageManifest, NodeImageLayer, IMAGE_UPLOAD_CHUNK_BYTES, MAX_IMAGE_CONFIG_BYTES,
    MAX_IMAGE_LAYERS,
};
use flate2::write::MultiGzDecoder;
use futures_util::stream;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::io::Write;
use std::time::Instant;
use tokio::io::AsyncReadExt;
use uuid::Uuid;

/// Allows checking 1 image config digest + all `MAX_IMAGE_LAYERS` unique layer digests in one call.
const MAX_CHECK_DIGESTS: usize = MAX_IMAGE_LAYERS + 1;
const OCI_LAYER_GZIP_MEDIA_TYPE: &str = "application/vnd.oci.image.layer.v1.tar+gzip";
const BLOB_STREAM_CHUNK_BYTES: usize = 64 * 1024;

fn principal_owner_id(ctx: &AuthContext) -> String {
    ctx.image_owner_scope()
}

fn is_length_limit_error(err: &axum::Error) -> bool {
    if err
        .to_string()
        .to_ascii_lowercase()
        .contains("length limit")
    {
        return true;
    }
    let mut cur: Option<&(dyn std::error::Error + 'static)> = std::error::Error::source(err);
    while let Some(src) = cur {
        if src
            .to_string()
            .to_ascii_lowercase()
            .contains("length limit")
        {
            return true;
        }
        cur = src.source();
    }
    false
}

fn require_push_enabled(state: &AppState) -> ApiResult<()> {
    if state.image_cache_bytes == 0 {
        return Err(ApiErr(
            StatusCode::SERVICE_UNAVAILABLE,
            "Built-in local image push is disabled on this Hub (--image-cache-mb=0).".into(),
        ));
    }
    Ok(())
}

/// Validates and extracts `(normalized_os, normalized_arch, diff_ids)` from an OCI image config JSON blob.
pub fn parse_oci_image_config(bytes: &[u8]) -> ApiResult<(String, String, Vec<String>)> {
    if bytes.is_empty() || bytes.len() > MAX_IMAGE_CONFIG_BYTES {
        return Err(ApiErr(
            StatusCode::BAD_REQUEST,
            format!("Image config blob must be 1-{MAX_IMAGE_CONFIG_BYTES} bytes."),
        ));
    }
    let val: Value = serde_json::from_slice(bytes).map_err(|e| {
        ApiErr(
            StatusCode::BAD_REQUEST,
            format!("Invalid image config JSON: {e}"),
        )
    })?;
    let os_raw = val.get("os").and_then(Value::as_str).ok_or_else(|| {
        ApiErr(
            StatusCode::BAD_REQUEST,
            "Image config missing 'os' field.".into(),
        )
    })?;
    let arch_raw = val
        .get("architecture")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            ApiErr(
                StatusCode::BAD_REQUEST,
                "Image config missing 'architecture' field.".into(),
            )
        })?;
    let os = normalize_oci_os(os_raw);
    let arch = normalize_oci_arch(arch_raw);
    if os.is_empty() || arch.is_empty() {
        return Err(ApiErr(
            StatusCode::BAD_REQUEST,
            "Image config 'os' and 'architecture' must be non-empty.".into(),
        ));
    }
    let raw_diffs = val
        .get("rootfs")
        .and_then(|r| r.get("diff_ids"))
        .and_then(Value::as_array)
        .ok_or_else(|| {
            ApiErr(
                StatusCode::BAD_REQUEST,
                "Image config missing 'rootfs.diff_ids' array.".into(),
            )
        })?;
    if raw_diffs.is_empty() || raw_diffs.len() > MAX_IMAGE_LAYERS {
        return Err(ApiErr(
            StatusCode::BAD_REQUEST,
            format!("Image config must contain 1-{MAX_IMAGE_LAYERS} rootfs diff_ids."),
        ));
    }
    let mut diff_ids = Vec::with_capacity(raw_diffs.len());
    for entry in raw_diffs {
        let s = entry.as_str().ok_or_else(|| {
            ApiErr(
                StatusCode::BAD_REQUEST,
                "Every entry in 'rootfs.diff_ids' must be a sha256 digest string.".into(),
            )
        })?;
        diff_ids.push(validate_sha256_digest(s)?.to_string());
    }
    Ok((os, arch, diff_ids))
}

/// Runs LRU eviction and unlinks evicted blob files.
/// Caller MUST run on a blocking thread (e.g. inside `tokio::task::spawn_blocking`) while holding `state.gc_mutex`.
fn run_lru_gc_locked(state: &AppState, extra_pinned: &[String]) -> ApiResult<u64> {
    let mut pinned = state.in_flight_image_pins.all_pinned_blob_digests();
    for d in extra_pinned {
        pinned.insert(d.clone());
    }
    let (evicted, remaining) = state.store.evict_lru_image_blobs(
        state.image_cache_bytes,
        &pinned,
        BLOB_GRACE_PERIOD_SECS,
    )?;
    for digest in evicted {
        if let Ok(path) = blob_file_path(&state.blobs_dir, &digest) {
            let _ = std::fs::remove_file(path);
        }
    }
    Ok(remaining)
}

async fn blob_exists_on_disk(blobs_dir: &std::path::Path, digest: &str) -> ApiResult<bool> {
    let path = blob_file_path(blobs_dir, digest)?;
    Ok(tokio::fs::metadata(&path)
        .await
        .is_ok_and(|meta| meta.is_file()))
}

pub(crate) async fn all_manifest_blobs_on_disk(
    state: &AppState,
    manifest: &ImageManifestRecord,
) -> bool {
    for digest in manifest.all_blob_digests() {
        let Ok(path) = blob_file_path(&state.blobs_dir, &digest) else {
            return false;
        };
        if !tokio::fs::metadata(&path)
            .await
            .is_ok_and(|meta| meta.is_file())
        {
            return false;
        }
    }
    true
}

/// `POST /api/v1/images/blobs/check` — proof-of-possession scoped existence & config-cache lookup.
pub async fn check_blobs(
    State(state): State<AppState>,
    Extension(PeerAddr(peer)): Extension<PeerAddr>,
    method: Method,
    headers: HeaderMap,
    Json(req): Json<CheckBlobsRequest>,
) -> ApiResult<impl IntoResponse> {
    let ctx = state.authenticate(&method, &headers, peer)?;
    ctx.require_access(AccessLevel::Full)?;
    require_push_enabled(&state)?;

    if req.digests.len() > MAX_CHECK_DIGESTS {
        return Err(ApiErr(
            StatusCode::BAD_REQUEST,
            format!("At most {MAX_CHECK_DIGESTS} digests may be checked per request."),
        ));
    }

    let owner_id = principal_owner_id(&ctx);
    let mut present = Vec::new();
    let mut missing = Vec::new();
    let mut seen = HashSet::new();

    for raw in &req.digests {
        let digest = validate_sha256_digest(raw)?;
        if !seen.insert(digest) {
            continue;
        }
        let owned = state.store.owner_has_blob(digest, &owner_id)?;
        let on_disk = blob_exists_on_disk(&state.blobs_dir, digest).await?;
        if owned && on_disk {
            present.push(digest.to_string());
        } else {
            missing.push(digest.to_string());
        }
    }
    if !present.is_empty() {
        let _ = state.store.touch_image_blobs(&present);
    }

    let existing_manifest = if let Some(ref cfg_raw) = req.config_digest {
        let cfg = validate_sha256_digest(cfg_raw)?;
        match state
            .store
            .find_existing_manifest_by_config(cfg, &owner_id)?
        {
            Some(m) if all_manifest_blobs_on_disk(&state, &m).await => {
                let _ = state.store.touch_image_manifest_and_blobs(&m.digest);
                Some(ExistingImageManifest {
                    image_ref: m.image_ref(),
                    digest: m.digest,
                    name: m.name,
                    os: m.os,
                    arch: m.arch,
                    uncompressed_size_bytes: m.uncompressed_size_bytes,
                })
            }
            _ => None,
        }
    } else {
        None
    };

    Ok(Json(CheckBlobsResponse {
        present,
        missing,
        existing_manifest,
        max_chunk_bytes: IMAGE_UPLOAD_CHUNK_BYTES as u64,
        max_image_bytes: state.max_uploaded_image_bytes,
    }))
}

/// `POST /api/v1/images/uploads` — start a chunked blob upload session.
pub async fn start_upload(
    State(state): State<AppState>,
    Extension(PeerAddr(peer)): Extension<PeerAddr>,
    method: Method,
    headers: HeaderMap,
    Json(req): Json<berth_common::StartBlobUploadRequest>,
) -> ApiResult<impl IntoResponse> {
    let ctx = state.authenticate(&method, &headers, peer)?;
    ctx.require_access(AccessLevel::Full)?;
    require_push_enabled(&state)?;

    let digest = validate_sha256_digest(&req.digest)?.to_string();
    if req.total_size == 0 {
        return Err(ApiErr(
            StatusCode::BAD_REQUEST,
            "Blob total_size must be greater than 0.".into(),
        ));
    }
    match req.kind {
        BlobKind::Config => {
            if req.total_size > MAX_IMAGE_CONFIG_BYTES as u64 {
                return Err(ApiErr(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    format!(
                        "Config blob size ({} bytes) exceeds maximum ({MAX_IMAGE_CONFIG_BYTES} bytes).",
                        req.total_size
                    ),
                ));
            }
        }
        BlobKind::Layer => {
            let max_layer = state.image_cache_bytes.min(state.max_uploaded_image_bytes);
            if req.total_size > max_layer {
                return Err(ApiErr(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    format!(
                        "Layer blob size ({} bytes) exceeds maximum allowed ({max_layer} bytes).",
                        req.total_size
                    ),
                ));
            }
        }
    }

    let owner_id = principal_owner_id(&ctx);
    let upload_id = Uuid::new_v4().to_string();

    // Atomically reap idle sessions, verify concurrency + dangling byte caps, and reserve the
    // slot before touching disk.
    let reserved_slot = state.upload_sessions.try_reserve_slot(
        UploadReserveRequest {
            upload_id: upload_id.clone(),
            owner_key_id: &owner_id,
            total_size: req.total_size,
            max_global_sessions: MAX_GLOBAL_UPLOAD_SESSIONS,
            max_owner_sessions: MAX_OWNER_UPLOAD_SESSIONS,
            max_dangling_bytes: MAX_DANGLING_BLOB_BYTES_PER_OWNER,
        },
        || Ok(state.store.dangling_blob_bytes_for_owner(&owner_id)?),
    )?;

    let tmp_dir = state.blobs_dir.join("tmp");
    let temp_path = tmp_dir.join(format!("{upload_id}.part"));
    let temp_path_bg = temp_path.clone();

    let file = tokio::task::spawn_blocking(move || -> ApiResult<std::fs::File> {
        std::fs::create_dir_all(&tmp_dir).map_err(|e| {
            ApiErr(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("Failed to prepare blob tmp directory: {e}"),
            )
        })?;
        let mut opts = std::fs::OpenOptions::new();
        opts.create_new(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        opts.open(&temp_path_bg).map_err(|e| {
            ApiErr(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("Failed to create temporary blob file: {e}"),
            )
        })
    })
    .await
    .map_err(|e| {
        ApiErr(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("Upload initialization worker failed: {e}"),
        )
    })??;

    let gzip_decoder = match req.kind {
        BlobKind::Config => None,
        BlobKind::Layer => Some(MultiGzDecoder::new(BoundedSha256Writer::new(
            state.max_uploaded_image_bytes,
        ))),
    };

    reserved_slot.activate(UploadSession {
        expected_digest: digest,
        kind: req.kind,
        total_size: req.total_size,
        offset: 0,
        temp_path,
        file: Some(file),
        compressed_hasher: Sha256::new(),
        gzip_decoder,
        last_activity: Instant::now(),
        committed: false,
    });

    Ok((
        StatusCode::CREATED,
        Json(berth_common::StartBlobUploadResponse {
            upload_id,
            offset: 0,
            max_chunk_bytes: IMAGE_UPLOAD_CHUNK_BYTES as u64,
        }),
    ))
}

/// `PATCH /api/v1/images/uploads/{upload_id}` — append an ordered chunk (1..=16 MiB) with
/// incremental SHA-256 and bounded gzip bomb checking.
pub async fn upload_chunk(
    State(state): State<AppState>,
    Extension(PeerAddr(peer)): Extension<PeerAddr>,
    method: Method,
    headers: HeaderMap,
    Path(upload_id): Path<String>,
    body: Body,
) -> ApiResult<impl IntoResponse> {
    // Authenticate and validate session ownership/offset BEFORE buffering any request body bytes.
    let ctx = state.authenticate(&method, &headers, peer)?;
    ctx.require_access(AccessLevel::Full)?;
    require_push_enabled(&state)?;

    let req_offset: u64 = headers
        .get("x-berth-offset")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok())
        .ok_or_else(|| {
            ApiErr(
                StatusCode::BAD_REQUEST,
                "Missing or invalid 'X-Berth-Offset' header.".into(),
            )
        })?;

    let owner_id = principal_owner_id(&ctx);
    let slot = state.upload_sessions.get(&upload_id).ok_or_else(|| {
        ApiErr(
            StatusCode::NOT_FOUND,
            "Upload session not found or expired.".into(),
        )
    })?;
    if slot.owner_key_id != owner_id {
        return Err(ApiErr(
            StatusCode::FORBIDDEN,
            "You do not own this upload session.".into(),
        ));
    }

    // Fast pre-check on session state, offset, and declared Content-Length before reading up to 16 MiB.
    {
        let guard = slot.inner.try_lock().map_err(|_| {
            ApiErr(
                StatusCode::CONFLICT,
                "Concurrent chunk upload on the same upload session.".into(),
            )
        })?;
        let Some(sess) = guard.as_ref() else {
            return Err(ApiErr(
                StatusCode::NOT_FOUND,
                "Upload session already completed or aborted.".into(),
            ));
        };
        if sess.offset != req_offset {
            return Err(ApiErr(
                StatusCode::CONFLICT,
                format!(
                    "Upload offset mismatch: expected {}, got {req_offset}.",
                    sess.offset
                ),
            ));
        }
        if let Some(cl) = headers
            .get(header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.trim().parse::<u64>().ok())
        {
            if cl == 0 {
                return Err(ApiErr(
                    StatusCode::BAD_REQUEST,
                    "Upload chunk body cannot be empty.".into(),
                ));
            }
            if cl > IMAGE_UPLOAD_CHUNK_BYTES as u64 {
                return Err(ApiErr(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    format!(
                        "Upload chunk ({cl} bytes) exceeds maximum chunk size ({IMAGE_UPLOAD_CHUNK_BYTES} bytes)."
                    ),
                ));
            }
            if sess
                .offset
                .checked_add(cl)
                .is_none_or(|n| n > sess.total_size)
            {
                return Err(ApiErr(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "Upload chunk exceeds declared blob total_size.".into(),
                ));
            }
        }
    }

    let body = axum::body::to_bytes(body, IMAGE_UPLOAD_CHUNK_BYTES)
        .await
        .map_err(|e| {
            if is_length_limit_error(&e) {
                ApiErr(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    format!("Upload chunk exceeds maximum chunk size ({IMAGE_UPLOAD_CHUNK_BYTES} bytes)."),
                )
            } else {
                ApiErr(
                    StatusCode::BAD_REQUEST,
                    format!("Failed to read upload chunk body: {e}"),
                )
            }
        })?;

    if body.is_empty() {
        return Err(ApiErr(
            StatusCode::BAD_REQUEST,
            "Upload chunk body cannot be empty.".into(),
        ));
    }
    if body.len() > IMAGE_UPLOAD_CHUNK_BYTES {
        return Err(ApiErr(
            StatusCode::PAYLOAD_TOO_LARGE,
            format!(
                "Upload chunk ({} bytes) exceeds maximum chunk size ({IMAGE_UPLOAD_CHUNK_BYTES} bytes).",
                body.len()
            ),
        ));
    }

    let registry = state.upload_sessions.clone();
    let max_image_bytes = state.max_uploaded_image_bytes;
    let uid = upload_id.clone();
    let new_offset = tokio::task::spawn_blocking(move || -> ApiResult<u64> {
        let mut guard = slot.inner.try_lock().map_err(|_| {
            ApiErr(
                StatusCode::CONFLICT,
                "Concurrent chunk upload on the same upload session.".into(),
            )
        })?;
        let Some(sess) = guard.as_mut() else {
            return Err(ApiErr(
                StatusCode::NOT_FOUND,
                "Upload session already completed or aborted.".into(),
            ));
        };
        if sess.offset != req_offset {
            return Err(ApiErr(
                StatusCode::CONFLICT,
                format!(
                    "Upload offset mismatch: expected {}, got {req_offset}.",
                    sess.offset
                ),
            ));
        }
        let next_offset = sess.offset.checked_add(body.len() as u64);
        if next_offset.is_none_or(|n| n > sess.total_size) {
            guard.take();
            registry.remove(&uid);
            return Err(ApiErr(
                StatusCode::PAYLOAD_TOO_LARGE,
                "Uploaded bytes exceed declared blob total_size; upload aborted.".into(),
            ));
        }

        if let Some(ref mut f) = sess.file {
            if let Err(e) = f.write_all(&body) {
                guard.take();
                registry.remove(&uid);
                return Err(ApiErr(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("Failed to write upload chunk: {e}"),
                ));
            }
        } else {
            guard.take();
            registry.remove(&uid);
            return Err(ApiErr(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Upload session file handle closed unexpectedly.".into(),
            ));
        }

        sess.compressed_hasher.update(&body);

        if let Some(ref mut dec) = sess.gzip_decoder {
            if let Err(e) = dec.write_all(&body) {
                let overflowed = dec.get_ref().overflowed;
                guard.take();
                registry.remove(&uid);
                if overflowed {
                    return Err(ApiErr(
                        StatusCode::PAYLOAD_TOO_LARGE,
                        format!(
                            "Decompressed layer exceeds maximum allowed image size ({max_image_bytes} bytes); upload aborted."
                        ),
                    ));
                }
                return Err(ApiErr(
                    StatusCode::BAD_REQUEST,
                    format!("Invalid gzip layer stream: {e}"),
                ));
            }
        }

        sess.offset = next_offset.unwrap();
        sess.last_activity = Instant::now();
        Ok(sess.offset)
    })
    .await
    .map_err(|e| {
        ApiErr(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("Chunk upload worker failed: {e}"),
        )
    })??;

    Ok(Json(BlobUploadChunkResponse {
        upload_id,
        offset: new_offset,
    }))
}

/// `PUT /api/v1/images/uploads/{upload_id}` — verify SHA-256 + gzip/config integrity and commit blob.
pub async fn complete_upload(
    State(state): State<AppState>,
    Extension(PeerAddr(peer)): Extension<PeerAddr>,
    method: Method,
    headers: HeaderMap,
    Path(upload_id): Path<String>,
) -> ApiResult<impl IntoResponse> {
    let ctx = state.authenticate(&method, &headers, peer)?;
    ctx.require_access(AccessLevel::Full)?;
    require_push_enabled(&state)?;

    let owner_id = principal_owner_id(&ctx);
    let slot = state.upload_sessions.get(&upload_id).ok_or_else(|| {
        ApiErr(
            StatusCode::NOT_FOUND,
            "Upload session not found or expired.".into(),
        )
    })?;
    if slot.owner_key_id != owner_id {
        return Err(ApiErr(
            StatusCode::FORBIDDEN,
            "You do not own this upload session.".into(),
        ));
    }

    let state_bg = state.clone();
    let uid = upload_id.clone();
    let resp = tokio::task::spawn_blocking(move || -> ApiResult<CompleteBlobUploadResponse> {
        let mut sess = {
            let mut guard = slot.inner.try_lock().map_err(|_| {
                ApiErr(
                    StatusCode::CONFLICT,
                    "Upload session is currently busy processing a chunk.".into(),
                )
            })?;
            let Some(cur) = guard.as_ref() else {
                return Err(ApiErr(
                    StatusCode::NOT_FOUND,
                    "Upload session already completed or aborted.".into(),
                ));
            };
            if cur.offset != cur.total_size {
                return Err(ApiErr(
                    StatusCode::BAD_REQUEST,
                    format!(
                        "Upload incomplete: received {} of {} bytes.",
                        cur.offset, cur.total_size
                    ),
                ));
            }
            let taken = guard.take().unwrap();
            state_bg.upload_sessions.remove(&uid);
            taken
        };

        // Flush and sync temp file before verification & atomic rename.
        if let Some(mut f) = sess.file.take() {
            f.flush().map_err(|e| {
                ApiErr(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("Failed to flush blob file: {e}"),
                )
            })?;
            f.sync_data().map_err(|e| {
                ApiErr(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("Failed to sync blob file: {e}"),
                )
            })?;
        }

        let actual_digest = format!(
            "sha256:{}",
            hex::encode(sess.compressed_hasher.clone().finalize())
        );
        if actual_digest != sess.expected_digest {
            return Err(ApiErr(
                StatusCode::BAD_REQUEST,
                format!(
                    "Blob digest mismatch: expected {}, got {actual_digest}.",
                    sess.expected_digest
                ),
            ));
        }

        let (diff_id, uncompressed_size) = match sess.kind {
            BlobKind::Config => {
                let bytes = std::fs::read(&sess.temp_path).map_err(|e| {
                    ApiErr(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        format!("Failed to read config blob: {e}"),
                    )
                })?;
                let _ = parse_oci_image_config(&bytes)?;
                (None, sess.total_size)
            }
            BlobKind::Layer => {
                let mut dec = sess.gzip_decoder.take().ok_or_else(|| {
                    ApiErr(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "Layer gzip verifier missing.".into(),
                    )
                })?;
                if let Err(e) = dec.try_finish() {
                    if dec.get_ref().overflowed {
                        return Err(ApiErr(
                            StatusCode::PAYLOAD_TOO_LARGE,
                            format!(
                                "Decompressed layer exceeds maximum allowed image size ({} bytes).",
                                state_bg.max_uploaded_image_bytes
                            ),
                        ));
                    }
                    return Err(ApiErr(
                        StatusCode::BAD_REQUEST,
                        format!("Invalid or truncated gzip layer stream: {e}"),
                    ));
                }
                let writer = dec.finish().map_err(|e| {
                    ApiErr(
                        StatusCode::BAD_REQUEST,
                        format!("Invalid or truncated gzip layer stream: {e}"),
                    )
                })?;
                if writer.overflowed || writer.written > state_bg.max_uploaded_image_bytes {
                    return Err(ApiErr(
                        StatusCode::PAYLOAD_TOO_LARGE,
                        format!(
                            "Decompressed layer exceeds maximum allowed image size ({} bytes).",
                            state_bg.max_uploaded_image_bytes
                        ),
                    ));
                }
                if writer.written == 0 {
                    return Err(ApiErr(
                        StatusCode::BAD_REQUEST,
                        "Decompressed layer tar cannot be empty.".into(),
                    ));
                }
                let diff = format!("sha256:{}", hex::encode(writer.hasher.finalize()));
                (Some(diff), writer.written)
            }
        };

        let final_path = blob_file_path(&state_bg.blobs_dir, &actual_digest)?;
        let now = now_iso();
        let blob_rec = ImageBlobRecord {
            digest: actual_digest.clone(),
            kind: sess.kind,
            size_bytes: sess.total_size,
            diff_id: diff_id.clone(),
            uncompressed_size,
            created_at: now,
        };

        {
            let _gc_guard = state_bg.gc_mutex.lock().unwrap();
            let mut already_existed = final_path.is_file();
            if already_existed {
                let _ = std::fs::remove_file(&sess.temp_path);
            } else {
                if let Some(parent) = final_path.parent() {
                    std::fs::create_dir_all(parent).map_err(|e| {
                        ApiErr(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            format!("Failed to create blob shard directory: {e}"),
                        )
                    })?;
                }
                match std::fs::rename(&sess.temp_path, &final_path) {
                    Ok(()) => {}
                    Err(_) if final_path.is_file() => {
                        let _ = std::fs::remove_file(&sess.temp_path);
                        already_existed = true;
                    }
                    Err(e) => {
                        return Err(ApiErr(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            format!("Failed to commit blob to store: {e}"),
                        ));
                    }
                }
            }
            sess.committed = true;

            state_bg
                .store
                .upsert_image_blob_and_owner(&blob_rec, &owner_id)?;
            let remaining = run_lru_gc_locked(&state_bg, std::slice::from_ref(&actual_digest))?;
            if remaining > state_bg.image_cache_bytes && !already_existed {
                let _ = state_bg.store.remove_image_blob_by_digest(&actual_digest);
                let _ = std::fs::remove_file(&final_path);
                return Err(ApiErr(
                    StatusCode::INSUFFICIENT_STORAGE,
                    "Hub image cache is full of active in-flight deployments. Wait for active deploys to finish or raise --image-cache-mb."
                        .into(),
                ));
            }
        }

        Ok(CompleteBlobUploadResponse {
            digest: actual_digest,
            kind: sess.kind,
            size_bytes: sess.total_size,
            diff_id,
            uncompressed_size,
        })
    })
    .await
    .map_err(|e| {
        ApiErr(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("Upload completion worker failed: {e}"),
        )
    })??;

    Ok(Json(resp))
}

/// `DELETE /api/v1/images/uploads/{upload_id}` — cancel an upload session and delete its `.part` file.
pub async fn abort_upload(
    State(state): State<AppState>,
    Extension(PeerAddr(peer)): Extension<PeerAddr>,
    method: Method,
    headers: HeaderMap,
    Path(upload_id): Path<String>,
) -> ApiResult<impl IntoResponse> {
    let ctx = state.authenticate(&method, &headers, peer)?;
    ctx.require_access(AccessLevel::Full)?;
    require_push_enabled(&state)?;

    let owner_id = principal_owner_id(&ctx);
    let slot = state
        .upload_sessions
        .remove_if_owned(&upload_id, &owner_id)?;

    // Offload blocking mutex wait (against any in-flight chunk write/decompression) and `.part`
    // file unlink onto Tokio's blocking pool so async runtime worker threads are never stalled.
    let _ = tokio::task::spawn_blocking(move || {
        if let Ok(mut guard) = slot.inner.lock() {
            guard.take(); // Drop closes file handle and unlinks `.part`
        }
    })
    .await;
    Ok(StatusCode::NO_CONTENT)
}

/// `POST /api/v1/images/manifests` — validate caller-owned config + layers and mint canonical `berth://` ref.
pub async fn create_manifest(
    State(state): State<AppState>,
    Extension(PeerAddr(peer)): Extension<PeerAddr>,
    method: Method,
    headers: HeaderMap,
    Json(req): Json<CreateImageManifestRequest>,
) -> ApiResult<impl IntoResponse> {
    let ctx = state.authenticate(&method, &headers, peer)?;
    ctx.require_access(AccessLevel::Full)?;
    require_push_enabled(&state)?;

    let name = validate_berth_image_name(&req.name)?;
    let config_digest = validate_sha256_digest(&req.config_digest)?.to_string();
    if req.layers.is_empty() || req.layers.len() > MAX_IMAGE_LAYERS {
        return Err(ApiErr(
            StatusCode::BAD_REQUEST,
            format!("Image manifest must reference 1-{MAX_IMAGE_LAYERS} layer blobs."),
        ));
    }
    let mut layer_digests = Vec::with_capacity(req.layers.len());
    for raw in &req.layers {
        layer_digests.push(validate_sha256_digest(raw)?.to_string());
    }

    let owner_id = principal_owner_id(&ctx);

    // Proof-of-possession: caller MUST own the config blob and every layer blob!
    if !state.store.owner_has_blob(&config_digest, &owner_id)? {
        return Err(ApiErr(
            StatusCode::FORBIDDEN,
            format!("Config blob '{config_digest}' has not been uploaded by this credential."),
        ));
    }
    for d in &layer_digests {
        if !state.store.owner_has_blob(d, &owner_id)? {
            return Err(ApiErr(
                StatusCode::FORBIDDEN,
                format!("Layer blob '{d}' has not been uploaded by this credential."),
            ));
        }
    }

    let config_blob = state.store.get_image_blob(&config_digest)?.ok_or_else(|| {
        ApiErr(
            StatusCode::CONFLICT,
            "Config blob is missing from Hub store; re-upload the image.".into(),
        )
    })?;
    if config_blob.kind != BlobKind::Config {
        return Err(ApiErr(
            StatusCode::BAD_REQUEST,
            "Referenced config_digest is not a config blob.".into(),
        ));
    }
    let config_path = blob_file_path(&state.blobs_dir, &config_digest)?;
    let config_bytes = tokio::fs::read(&config_path).await.map_err(|_| {
        ApiErr(
            StatusCode::CONFLICT,
            "Config blob file was evicted from Hub cache; re-upload the image.".into(),
        )
    })?;
    let (os, arch, diff_ids) = parse_oci_image_config(&config_bytes)?;
    if os != "linux" {
        return Err(ApiErr(
            StatusCode::BAD_REQUEST,
            format!("Only Linux container images are supported (got os='{os}')."),
        ));
    }
    if layer_digests.len() != diff_ids.len() {
        return Err(ApiErr(
            StatusCode::BAD_REQUEST,
            format!(
                "Manifest layer count ({}) does not match image config rootfs.diff_ids ({}).",
                layer_digests.len(),
                diff_ids.len()
            ),
        ));
    }

    let mut layers = Vec::with_capacity(layer_digests.len());
    let mut uncompressed_total: u64 = config_blob.size_bytes;
    let mut compressed_total: u64 = config_blob.size_bytes;

    for (idx, (digest, expected_diff_id)) in layer_digests.iter().zip(diff_ids.iter()).enumerate() {
        let blob = state.store.get_image_blob(digest)?.ok_or_else(|| {
            ApiErr(
                StatusCode::CONFLICT,
                format!("Layer blob '{digest}' is missing from Hub store; re-upload the image."),
            )
        })?;
        if blob.kind != BlobKind::Layer {
            return Err(ApiErr(
                StatusCode::BAD_REQUEST,
                format!("Blob '{digest}' is not a layer blob."),
            ));
        }
        if !blob_exists_on_disk(&state.blobs_dir, digest).await? {
            return Err(ApiErr(
                StatusCode::CONFLICT,
                format!("Layer blob '{digest}' was evicted from Hub cache; re-upload the image."),
            ));
        }
        if blob.diff_id.as_deref() != Some(expected_diff_id.as_str()) {
            return Err(ApiErr(
                StatusCode::BAD_REQUEST,
                format!(
                    "Layer {idx} diff_id mismatch: config expects {expected_diff_id}, blob verified as {}.",
                    blob.diff_id.as_deref().unwrap_or("<none>")
                ),
            ));
        }
        uncompressed_total = uncompressed_total
            .checked_add(blob.uncompressed_size)
            .ok_or_else(|| {
                ApiErr(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "Total uncompressed image size overflowed.".into(),
                )
            })?;
        if uncompressed_total > state.max_uploaded_image_bytes {
            return Err(ApiErr(
                StatusCode::PAYLOAD_TOO_LARGE,
                format!(
                    "Total uncompressed image size ({uncompressed_total} bytes) exceeds Hub maximum ({} bytes).",
                    state.max_uploaded_image_bytes
                ),
            ));
        }
        compressed_total = compressed_total.saturating_add(blob.size_bytes);
        layers.push(NodeImageLayer {
            digest: digest.clone(),
            diff_id: expected_diff_id.clone(),
            size_bytes: blob.size_bytes,
            uncompressed_size: blob.uncompressed_size,
            media_type: OCI_LAYER_GZIP_MEDIA_TYPE.to_string(),
        });
    }

    let canonical_payload = serde_json::to_string(&json!({
        "name": name,
        "config_digest": config_digest,
        "layers": layers,
    }))
    .map_err(|e| ApiErr(StatusCode::INTERNAL_SERVER_ERROR, format!("{e}")))?;
    let manifest_digest = format!("sha256:{}", sha256_hex(&canonical_payload));
    let now = now_iso();
    let rec = ImageManifestRecord {
        digest: manifest_digest.clone(),
        name: name.clone(),
        config_digest,
        config_size: config_blob.size_bytes,
        os: os.clone(),
        arch: arch.clone(),
        compressed_size_bytes: compressed_total,
        uncompressed_size_bytes: uncompressed_total,
        layers,
        created_at: now,
    };

    let image_ref = rec.image_ref();
    let state_bg = state.clone();
    let owner_id_bg = owner_id.clone();
    tokio::task::spawn_blocking(move || -> ApiResult<()> {
        let _gc_guard = state_bg.gc_mutex.lock().unwrap();
        // Re-verify inside gc_mutex that neither config nor any layer blob was concurrently
        // evicted by LRU GC before inserting manifest rows (prevents SQLite FK 500 errors).
        if !state_bg.store.owner_has_blob(&rec.config_digest, &owner_id_bg)?
            || state_bg.store.get_image_blob(&rec.config_digest)?.is_none()
            || !blob_file_path(&state_bg.blobs_dir, &rec.config_digest)?.is_file()
        {
            return Err(ApiErr(
                StatusCode::CONFLICT,
                "Config blob was evicted from Hub cache during commit; re-upload the image.".into(),
            ));
        }
        for layer in &rec.layers {
            if !state_bg.store.owner_has_blob(&layer.digest, &owner_id_bg)?
                || state_bg.store.get_image_blob(&layer.digest)?.is_none()
                || !blob_file_path(&state_bg.blobs_dir, &layer.digest)?.is_file()
            {
                return Err(ApiErr(
                    StatusCode::CONFLICT,
                    format!(
                        "Layer blob '{}' was evicted from Hub cache during commit; re-upload the image.",
                        layer.digest
                    ),
                ));
            }
        }
        state_bg
            .store
            .upsert_image_manifest_and_owner(&rec, &owner_id_bg)?;
        let keep_blobs = rec.all_blob_digests();
        let _ = run_lru_gc_locked(&state_bg, &keep_blobs)?;
        Ok(())
    })
    .await
    .map_err(|e| {
        ApiErr(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("Manifest commit worker failed: {e}"),
        )
    })??;
    state.store.record_audit(
        &ctx.actor_label(),
        "image.push",
        &name,
        &format!(
            "ref={image_ref} platform={os}/{arch} compressed={}B uncompressed={}B",
            compressed_total, uncompressed_total
        ),
        &ctx.remote_ip,
    );

    Ok((
        StatusCode::CREATED,
        Json(CreateImageManifestResponse {
            image_ref,
            digest: manifest_digest,
            name,
            os,
            arch,
            compressed_size_bytes: compressed_total,
            uncompressed_size_bytes: uncompressed_total,
        }),
    ))
}

// ---------------------------------------------------------------------------
// Node-Scoped Image Fetch Endpoints (berth-node -> berth-hub)
// ---------------------------------------------------------------------------

/// `GET /api/v1/node/images/manifests/{digest}` — node-scoped manifest fetch.
pub async fn node_get_manifest(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(raw_digest): Path<String>,
) -> ApiResult<impl IntoResponse> {
    let (node, _) = authenticate_node_bearer(&state, &headers)?;
    let digest = validate_sha256_digest(&raw_digest)?;

    let allowed = state
        .in_flight_image_pins
        .is_manifest_pinned_for_node(&node.id, digest)
        || state
            .store
            .is_manifest_referenced_by_node(&node.id, digest)?;
    if !allowed {
        return Err(ApiErr(
            StatusCode::NOT_FOUND,
            "Image manifest not found for this server.".into(),
        ));
    }

    let manifest = state
        .store
        .get_image_manifest(digest)?
        .ok_or_else(|| ApiErr(StatusCode::NOT_FOUND, "Image manifest not found.".into()))?;
    if !all_manifest_blobs_on_disk(&state, &manifest).await {
        return Err(ApiErr(
            StatusCode::NOT_FOUND,
            "One or more blobs for this manifest are missing on Hub.".into(),
        ));
    }
    let _ = state.store.touch_image_manifest_and_blobs(digest);
    Ok(Json(manifest.to_node_manifest()))
}

/// `GET /api/v1/node/images/blobs/{digest}` — node-scoped streaming blob download.
pub async fn node_get_blob(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(raw_digest): Path<String>,
) -> ApiResult<Response<Body>> {
    let (node, _) = authenticate_node_bearer(&state, &headers)?;
    let digest = validate_sha256_digest(&raw_digest)?;

    let allowed = state
        .in_flight_image_pins
        .is_blob_pinned_for_node(&node.id, digest)
        || state.store.is_blob_referenced_by_node(&node.id, digest)?;
    if !allowed {
        return Err(ApiErr(
            StatusCode::NOT_FOUND,
            "Image blob not found for this server.".into(),
        ));
    }

    let path = blob_file_path(&state.blobs_dir, digest)?;
    let file = tokio::fs::File::open(&path)
        .await
        .map_err(|_| ApiErr(StatusCode::NOT_FOUND, "Image blob file not found.".into()))?;
    let len = file
        .metadata()
        .await
        .map_err(|_| {
            ApiErr(
                StatusCode::NOT_FOUND,
                "Image blob metadata unavailable.".into(),
            )
        })?
        .len();
    let _ = state.store.touch_image_blobs(&[digest.to_string()]);

    let body_stream = stream::try_unfold(
        (file, vec![0u8; BLOB_STREAM_CHUNK_BYTES]),
        |(mut file, mut buf)| async move {
            let n = file.read(&mut buf).await?;
            if n == 0 {
                Ok::<_, std::io::Error>(None)
            } else {
                let chunk = Bytes::copy_from_slice(&buf[..n]);
                Ok(Some((chunk, (file, buf))))
            }
        },
    );

    Ok(Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/octet-stream")
        .header(header::CONTENT_LENGTH, len.to_string())
        .header("X-Berth-Digest", digest)
        .body(Body::from_stream(body_stream))
        .unwrap())
}
