use anyhow::{anyhow, Context, Result};
use axum::body::Body;
use axum::extract::{Path, State};
use axum::http::{header, HeaderValue, Method, Response, StatusCode};
use axum::routing::get;
use axum::Router;
use berth_common::{validate_sha256_digest, NodeImageManifest, MAX_IMAGE_CONFIG_BYTES};
use bytes::Bytes;
use flate2::write::MultiGzDecoder;
use futures_util::StreamExt;
use rand::rngs::OsRng;
use rand::RngCore;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::io::{self, Write};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot, watch};
use tokio_stream::wrappers::ReceiverStream;
use tracing::warn;

const OCI_MANIFEST_MEDIA_TYPE: &str = "application/vnd.oci.image.manifest.v1+json";
const OCI_CONFIG_MEDIA_TYPE: &str = "application/vnd.oci.image.config.v1+json";
const OCI_LAYER_GZIP_MEDIA_TYPE: &str = "application/vnd.oci.image.layer.v1.tar+gzip";
const MAX_IMAGE_LAYERS: usize = 256;
const HUB_MANIFEST_TIMEOUT_SECS: u64 = 30;
const HUB_BLOB_CHUNK_TIMEOUT_SECS: u64 = 60;

#[derive(Clone)]
pub struct HubImageClient {
    http: reqwest::Client,
    hub_http_url: String,
    node_token: String,
}

impl HubImageClient {
    pub fn new(hub_http_url: String, node_token: String) -> Result<Self> {
        let http = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(15))
            .build()
            .context("Failed to initialize Hub HTTP image client")?;
        Ok(Self {
            http,
            hub_http_url: hub_http_url.trim_end_matches('/').to_string(),
            node_token,
        })
    }

    pub async fn fetch_manifest(
        &self,
        digest: &str,
        cancel_rx: &mut watch::Receiver<bool>,
    ) -> Result<NodeImageManifest> {
        validate_sha256_digest(digest).map_err(|e| anyhow!("{e}"))?;
        let url = format!(
            "{}/api/v1/node/images/manifests/{digest}",
            self.hub_http_url
        );
        let req = self
            .http
            .get(&url)
            .bearer_auth(&self.node_token)
            .timeout(Duration::from_secs(HUB_MANIFEST_TIMEOUT_SECS));

        let resp = tokio::select! {
            biased;
            _ = wait_cancelled(cancel_rx) => {
                return Err(anyhow!("Deployment cancelled while fetching Berth image manifest"));
            }
            res = req.send() => {
                res.with_context(|| format!("Failed to fetch Berth image manifest '{digest}' from Hub"))?
            }
        };

        if resp.status() == StatusCode::NOT_FOUND {
            return Err(anyhow!(
                "Pushed Berth image '{digest}' is not available on berth-hub (it may have been evicted from Hub cache or is not authorized for this server). Re-push it with `berth push` or `berth deploy --local`."
            ));
        }
        if !resp.status().is_success() {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            return Err(anyhow!(
                "Hub rejected image manifest fetch for '{digest}' (HTTP {status}): {}",
                body.trim()
            ));
        }

        let manifest: NodeImageManifest = resp
            .json()
            .await
            .context("Failed to parse NodeImageManifest from berth-hub")?;
        if manifest.digest != digest {
            return Err(anyhow!(
                "Hub returned manifest digest '{}' for requested '{digest}'.",
                manifest.digest
            ));
        }
        validate_sha256_digest(&manifest.config_digest).map_err(|e| {
            anyhow!(
                "Hub returned invalid manifest config_digest '{}': {e}",
                manifest.config_digest
            )
        })?;
        Ok(manifest)
    }

    async fn fetch_blob_response(&self, digest: &str) -> Result<reqwest::Response> {
        validate_sha256_digest(digest).map_err(|e| anyhow!("{e}"))?;
        let url = format!("{}/api/v1/node/images/blobs/{digest}", self.hub_http_url);
        let resp = tokio::time::timeout(
            Duration::from_secs(HUB_BLOB_CHUNK_TIMEOUT_SECS),
            self.http.get(&url).bearer_auth(&self.node_token).send(),
        )
        .await
        .with_context(|| format!("Timed out waiting for Hub headers for blob '{digest}'"))?
        .with_context(|| format!("Failed to request blob '{digest}' from Hub"))?;
        if !resp.status().is_success() {
            let status = resp.status();
            return Err(anyhow!(
                "Hub returned HTTP {status} when fetching blob '{digest}'"
            ));
        }
        Ok(resp)
    }
}

async fn wait_cancelled(cancel_rx: &mut watch::Receiver<bool>) {
    loop {
        if *cancel_rx.borrow() {
            return;
        }
        if cancel_rx.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum AllowedBlob {
    Config {
        expected_size: u64,
    },
    Layer {
        expected_size: u64,
        expected_diff_id: String,
        expected_uncompressed_size: u64,
    },
}

impl AllowedBlob {
    fn expected_size(&self) -> u64 {
        match self {
            Self::Config { expected_size } | Self::Layer { expected_size, .. } => *expected_size,
        }
    }
}

struct BoundedDiffIdWriter {
    hasher: Sha256,
    written: u64,
    max_allowed: u64,
}

impl BoundedDiffIdWriter {
    fn new(max_allowed: u64) -> Self {
        Self {
            hasher: Sha256::new(),
            written: 0,
            max_allowed,
        }
    }
}

impl Write for BoundedDiffIdWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let next = self.written.saturating_add(buf.len() as u64);
        if next > self.max_allowed {
            return Err(io::Error::other(format!(
                "decompressed layer exceeded allowed uncompressed limit ({} bytes)",
                self.max_allowed
            )));
        }
        self.hasher.update(buf);
        self.written = next;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[derive(Clone)]
struct ProxyState {
    session_token: String,
    oci_manifest_digest: String,
    oci_manifest_bytes: Bytes,
    allowed_blobs: Arc<HashMap<String, AllowedBlob>>,
    hub_client: HubImageClient,
    max_uncompressed_bytes: u64,
    last_error: Arc<StdMutex<Option<String>>>,
}

impl ProxyState {
    fn record_error(&self, msg: String) {
        warn!(error = %msg, "loopback OCI proxy verification/fetch error");
        if let Ok(mut guard) = self.last_error.lock() {
            if guard.is_none() {
                *guard = Some(msg);
            }
        }
    }
}

pub struct LoopbackOciProxy {
    port: u16,
    session_token: String,
    oci_manifest_digest: String,
    last_error: Arc<StdMutex<Option<String>>>,
    shutdown_tx: Option<oneshot::Sender<()>>,
    server_task: Option<tokio::task::JoinHandle<()>>,
}

impl Drop for LoopbackOciProxy {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(handle) = self.server_task.take() {
            handle.abort();
        }
    }
}

impl LoopbackOciProxy {
    pub async fn start(
        manifest: &NodeImageManifest,
        hub_client: HubImageClient,
        max_uncompressed_bytes: u64,
    ) -> Result<Self> {
        validate_sha256_digest(&manifest.config_digest).map_err(|e| anyhow!("{e}"))?;
        if manifest.config_size == 0 || manifest.config_size > MAX_IMAGE_CONFIG_BYTES as u64 {
            return Err(anyhow!(
                "Invalid Berth image config size ({} bytes; expected 1..={MAX_IMAGE_CONFIG_BYTES}).",
                manifest.config_size
            ));
        }
        if manifest.layers.is_empty() {
            return Err(anyhow!("Berth image manifest has no layers."));
        }
        if manifest.layers.len() > MAX_IMAGE_LAYERS {
            return Err(anyhow!(
                "Berth image manifest exceeds maximum layer count ({MAX_IMAGE_LAYERS})."
            ));
        }

        let mut allowed_blobs = HashMap::with_capacity(manifest.layers.len() + 1);
        allowed_blobs.insert(
            manifest.config_digest.clone(),
            AllowedBlob::Config {
                expected_size: manifest.config_size,
            },
        );

        let mut oci_layers = Vec::with_capacity(manifest.layers.len());
        let mut computed_uncompressed = manifest.config_size;
        for layer in &manifest.layers {
            validate_sha256_digest(&layer.digest).map_err(|e| anyhow!("{e}"))?;
            validate_sha256_digest(&layer.diff_id).map_err(|e| anyhow!("{e}"))?;
            if layer.size_bytes == 0 || layer.uncompressed_size == 0 {
                return Err(anyhow!(
                    "Berth image layer '{}' has zero compressed or uncompressed size.",
                    layer.digest
                ));
            }
            computed_uncompressed = computed_uncompressed.saturating_add(layer.uncompressed_size);
            let entry = AllowedBlob::Layer {
                expected_size: layer.size_bytes,
                expected_diff_id: layer.diff_id.clone(),
                expected_uncompressed_size: layer.uncompressed_size,
            };
            if let Some(existing) = allowed_blobs.get(&layer.digest) {
                if existing != &entry {
                    return Err(anyhow!(
                        "Conflicting metadata for duplicate layer digest '{}' in manifest.",
                        layer.digest
                    ));
                }
            } else {
                allowed_blobs.insert(layer.digest.clone(), entry);
            }
            let media_type = if layer.media_type.trim().is_empty() {
                OCI_LAYER_GZIP_MEDIA_TYPE
            } else {
                layer.media_type.as_str()
            };
            oci_layers.push(json!({
                "mediaType": media_type,
                "digest": layer.digest,
                "size": layer.size_bytes,
            }));
        }

        if max_uncompressed_bytes > 0
            && (manifest.uncompressed_size_bytes > max_uncompressed_bytes
                || computed_uncompressed > max_uncompressed_bytes)
        {
            let size_mb =
                manifest.uncompressed_size_bytes.max(computed_uncompressed) / (1024 * 1024);
            let limit_mb = max_uncompressed_bytes / (1024 * 1024);
            return Err(anyhow!(
                "Berth image uncompressed size ({size_mb} MiB) exceeds node limit ({limit_mb} MiB)."
            ));
        }

        let oci_manifest_json = json!({
            "schemaVersion": 2,
            "mediaType": OCI_MANIFEST_MEDIA_TYPE,
            "config": {
                "mediaType": OCI_CONFIG_MEDIA_TYPE,
                "digest": manifest.config_digest,
                "size": manifest.config_size,
            },
            "layers": oci_layers,
        });
        let oci_manifest_vec = serde_json::to_vec(&oci_manifest_json)
            .context("Failed to serialize OCI image manifest")?;
        let oci_manifest_digest =
            format!("sha256:{}", hex::encode(Sha256::digest(&oci_manifest_vec)));

        let mut token_bytes = [0u8; 32];
        OsRng.fill_bytes(&mut token_bytes);
        let session_token = hex::encode(token_bytes);

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .context("Failed to bind loopback ephemeral OCI pull proxy")?;
        let port = listener
            .local_addr()
            .context("Failed to read loopback OCI proxy local address")?
            .port();

        let last_error = Arc::new(StdMutex::new(None));
        let state = ProxyState {
            session_token: session_token.clone(),
            oci_manifest_digest: oci_manifest_digest.clone(),
            oci_manifest_bytes: Bytes::from(oci_manifest_vec),
            allowed_blobs: Arc::new(allowed_blobs),
            hub_client,
            max_uncompressed_bytes,
            last_error: last_error.clone(),
        };

        let router = Router::new()
            .route("/v2/", get(v2_ping).head(v2_ping))
            .route(
                "/v2/{tok}/image/manifests/{reference}",
                get(serve_manifest).head(serve_manifest),
            )
            .route(
                "/v2/{tok}/image/blobs/{digest}",
                get(serve_blob).head(serve_blob),
            )
            .with_state(state);

        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
        let server_task = tokio::spawn(async move {
            let _ = axum::serve(listener, router)
                .with_graceful_shutdown(async move {
                    let _ = shutdown_rx.await;
                })
                .await;
        });

        Ok(Self {
            port,
            session_token,
            oci_manifest_digest,
            last_error,
            shutdown_tx: Some(shutdown_tx),
            server_task: Some(server_task),
        })
    }

    pub fn pull_ref(&self) -> String {
        format!(
            "127.0.0.1:{}/{}/image@{}",
            self.port, self.session_token, self.oci_manifest_digest
        )
    }

    pub fn last_error(&self) -> Option<String> {
        self.last_error.lock().ok().and_then(|g| g.clone())
    }

    pub async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(mut handle) = self.server_task.take() {
            if tokio::time::timeout(Duration::from_secs(2), &mut handle)
                .await
                .is_err()
            {
                handle.abort();
            }
        }
    }
}

async fn v2_ping() -> Response<Body> {
    Response::builder()
        .status(StatusCode::OK)
        .header("Docker-Distribution-Api-Version", "registry/2.0")
        .body(Body::empty())
        .unwrap()
}

async fn serve_manifest(
    State(state): State<ProxyState>,
    method: Method,
    Path((tok, reference)): Path<(String, String)>,
) -> Response<Body> {
    if !constant_time_eq(tok.as_bytes(), state.session_token.as_bytes())
        || reference != state.oci_manifest_digest
    {
        return Response::builder()
            .status(StatusCode::NOT_FOUND)
            .body(Body::empty())
            .unwrap();
    }
    let body = if method == Method::HEAD {
        Body::empty()
    } else {
        Body::from(state.oci_manifest_bytes.clone())
    };
    Response::builder()
        .status(StatusCode::OK)
        .header("Docker-Distribution-Api-Version", "registry/2.0")
        .header(header::CONTENT_TYPE, OCI_MANIFEST_MEDIA_TYPE)
        .header("Docker-Content-Digest", &state.oci_manifest_digest)
        .header(
            header::CONTENT_LENGTH,
            state.oci_manifest_bytes.len().to_string(),
        )
        .body(body)
        .unwrap()
}

async fn serve_blob(
    State(state): State<ProxyState>,
    method: Method,
    Path((tok, digest)): Path<(String, String)>,
) -> Response<Body> {
    if !constant_time_eq(tok.as_bytes(), state.session_token.as_bytes()) {
        return Response::builder()
            .status(StatusCode::NOT_FOUND)
            .body(Body::empty())
            .unwrap();
    }
    let Some(allowed) = state.allowed_blobs.get(&digest).cloned() else {
        return Response::builder()
            .status(StatusCode::NOT_FOUND)
            .body(Body::empty())
            .unwrap();
    };
    let expected_size = allowed.expected_size();

    if method == Method::HEAD {
        return Response::builder()
            .status(StatusCode::OK)
            .header("Docker-Distribution-Api-Version", "registry/2.0")
            .header(header::CONTENT_TYPE, "application/octet-stream")
            .header("Docker-Content-Digest", &digest)
            .header(header::CONTENT_LENGTH, expected_size.to_string())
            .header(header::ACCEPT_RANGES, "none")
            .body(Body::empty())
            .unwrap();
    }

    let upstream = match state.hub_client.fetch_blob_response(&digest).await {
        Ok(resp) => resp,
        Err(err) => {
            state.record_error(format!("{err:#}"));
            return Response::builder()
                .status(StatusCode::BAD_GATEWAY)
                .body(Body::empty())
                .unwrap();
        }
    };

    let (tx, rx) = mpsc::channel::<io::Result<Bytes>>(8);
    let state_bg = state.clone();
    let digest_bg = digest.clone();

    tokio::spawn(async move {
        let mut stream = upstream.bytes_stream();
        let mut compressed_hasher = Sha256::new();
        let mut compressed_seen = 0u64;
        let mut gzip_verifier = match &allowed {
            AllowedBlob::Config { .. } => None,
            AllowedBlob::Layer {
                expected_uncompressed_size,
                ..
            } => {
                let cap = if state_bg.max_uncompressed_bytes > 0 {
                    (*expected_uncompressed_size).min(state_bg.max_uncompressed_bytes)
                } else {
                    *expected_uncompressed_size
                };
                Some(MultiGzDecoder::new(BoundedDiffIdWriter::new(cap)))
            }
        };

        // Hold back the last non-empty chunk until EOF cryptographic verification passes so
        // dockerd never receives the final Content-Length byte of a corrupt or mismatched blob.
        let mut pending: Option<Bytes> = None;

        loop {
            let next_chunk = tokio::time::timeout(
                Duration::from_secs(HUB_BLOB_CHUNK_TIMEOUT_SECS),
                stream.next(),
            )
            .await;

            let maybe_item = match next_chunk {
                Ok(item) => item,
                Err(_) => {
                    let msg = format!("Timed out reading blob '{digest_bg}' from berth-hub");
                    state_bg.record_error(msg.clone());
                    let _ = tx.send(Err(io::Error::other(msg))).await;
                    return;
                }
            };

            let Some(item) = maybe_item else {
                break;
            };

            let chunk = match item {
                Ok(c) => c,
                Err(err) => {
                    let msg = format!("Stream error reading blob '{digest_bg}' from Hub: {err}");
                    state_bg.record_error(msg.clone());
                    let _ = tx.send(Err(io::Error::other(msg))).await;
                    return;
                }
            };
            if chunk.is_empty() {
                continue;
            }

            compressed_seen = compressed_seen.saturating_add(chunk.len() as u64);
            if compressed_seen > expected_size {
                let msg = format!(
                    "Blob '{digest_bg}' exceeded declared compressed size ({compressed_seen} > {expected_size} bytes)"
                );
                state_bg.record_error(msg.clone());
                let _ = tx.send(Err(io::Error::other(msg))).await;
                return;
            }

            compressed_hasher.update(&chunk);
            if let Some(ref mut decoder) = gzip_verifier {
                if let Err(err) = decoder.write_all(&chunk) {
                    let msg = format!("Layer '{digest_bg}' failed gzip/size verification: {err}");
                    state_bg.record_error(msg.clone());
                    let _ = tx.send(Err(io::Error::other(msg))).await;
                    return;
                }
            }

            if let Some(prev) = pending.replace(chunk) {
                if tx.send(Ok(prev)).await.is_err() {
                    return;
                }
            }
        }

        if compressed_seen != expected_size {
            let msg = format!(
                "Blob '{digest_bg}' size mismatch (received {compressed_seen}, expected {expected_size} bytes)"
            );
            state_bg.record_error(msg.clone());
            let _ = tx.send(Err(io::Error::other(msg))).await;
            return;
        }

        let actual_digest = format!("sha256:{}", hex::encode(compressed_hasher.finalize()));
        if actual_digest != digest_bg {
            let msg = format!(
                "Blob SHA-256 verification failed (got '{actual_digest}', expected '{digest_bg}')"
            );
            state_bg.record_error(msg.clone());
            let _ = tx.send(Err(io::Error::other(msg))).await;
            return;
        }

        if let (
            Some(decoder),
            AllowedBlob::Layer {
                expected_diff_id,
                expected_uncompressed_size,
                ..
            },
        ) = (gzip_verifier, &allowed)
        {
            match decoder.finish() {
                Ok(writer) => {
                    if writer.written != *expected_uncompressed_size {
                        let msg = format!(
                            "Layer '{digest_bg}' uncompressed size mismatch (got {}, expected {} bytes)",
                            writer.written, expected_uncompressed_size
                        );
                        state_bg.record_error(msg.clone());
                        let _ = tx.send(Err(io::Error::other(msg))).await;
                        return;
                    }
                    let actual_diff_id =
                        format!("sha256:{}", hex::encode(writer.hasher.finalize()));
                    if actual_diff_id != *expected_diff_id {
                        let msg = format!(
                            "Layer '{digest_bg}' diff_id mismatch (got '{actual_diff_id}', expected '{expected_diff_id}')"
                        );
                        state_bg.record_error(msg.clone());
                        let _ = tx.send(Err(io::Error::other(msg))).await;
                        return;
                    }
                }
                Err(err) => {
                    let msg = format!("Layer '{digest_bg}' failed gzip EOF verification: {err}");
                    state_bg.record_error(msg.clone());
                    let _ = tx.send(Err(io::Error::other(msg))).await;
                    return;
                }
            }
        }

        if let Some(last) = pending {
            let _ = tx.send(Ok(last)).await;
        }
    });

    let mut resp = Response::builder()
        .status(StatusCode::OK)
        .header("Docker-Distribution-Api-Version", "registry/2.0")
        .header(header::CONTENT_TYPE, "application/octet-stream")
        .header("Docker-Content-Digest", &digest)
        .header(header::CONTENT_LENGTH, expected_size.to_string())
        .header(header::ACCEPT_RANGES, "none")
        .body(Body::from_stream(ReceiverStream::new(rx)))
        .unwrap();
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

#[cfg(test)]
mod tests {
    use super::*;
    use berth_common::NodeImageLayer;
    use flate2::write::GzEncoder;
    use flate2::Compression;

    fn sha256_prefixed(data: &[u8]) -> String {
        format!("sha256:{}", hex::encode(Sha256::digest(data)))
    }

    fn gzip_bytes(raw: &[u8]) -> Vec<u8> {
        let mut enc = GzEncoder::new(Vec::new(), Compression::fast());
        enc.write_all(raw).unwrap();
        enc.finish().unwrap()
    }

    async fn spawn_mock_hub(
        expected_token: String,
        blobs: HashMap<String, Vec<u8>>,
    ) -> (String, tokio::task::JoinHandle<()>) {
        let blobs = Arc::new(blobs);
        let token = Arc::new(expected_token);
        let app = Router::new().route(
            "/api/v1/node/images/blobs/{digest}",
            get({
                let blobs = blobs.clone();
                let token = token.clone();
                move |headers: axum::http::HeaderMap, Path(digest): Path<String>| {
                    let blobs = blobs.clone();
                    let token = token.clone();
                    async move {
                        let auth = headers
                            .get(header::AUTHORIZATION)
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("");
                        if auth != format!("Bearer {}", *token) {
                            return StatusCode::UNAUTHORIZED.into_response_empty();
                        }
                        match blobs.get(&digest) {
                            Some(data) => Response::builder()
                                .status(StatusCode::OK)
                                .header(header::CONTENT_LENGTH, data.len().to_string())
                                .body(Body::from(data.clone()))
                                .unwrap(),
                            None => StatusCode::NOT_FOUND.into_response_empty(),
                        }
                    }
                }
            }),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (format!("http://{addr}"), handle)
    }

    trait EmptyResp {
        fn into_response_empty(self) -> Response<Body>;
    }

    impl EmptyResp for StatusCode {
        fn into_response_empty(self) -> Response<Body> {
            Response::builder()
                .status(self)
                .body(Body::empty())
                .unwrap()
        }
    }

    fn build_sample_fixture() -> (
        NodeImageManifest,
        HashMap<String, Vec<u8>>,
        Vec<u8>,
        Vec<u8>,
    ) {
        let raw_layer = b"pretend-tar-layer-payload-for-berth-oci-proxy-test".repeat(512);
        let diff_id = sha256_prefixed(&raw_layer);
        let gz_layer = gzip_bytes(&raw_layer);
        let layer_digest = sha256_prefixed(&gz_layer);

        let config_bytes = serde_json::to_vec(&json!({
            "os": "linux",
            "architecture": "amd64",
            "rootfs": { "type": "layers", "diff_ids": [diff_id] }
        }))
        .unwrap();
        let config_digest = sha256_prefixed(&config_bytes);

        let manifest = NodeImageManifest {
            digest: sha256_prefixed(b"sample-manifest"),
            name: "demo".into(),
            config_digest: config_digest.clone(),
            config_size: config_bytes.len() as u64,
            os: "linux".into(),
            arch: "amd64".into(),
            uncompressed_size_bytes: (config_bytes.len() + raw_layer.len()) as u64,
            layers: vec![NodeImageLayer {
                digest: layer_digest.clone(),
                diff_id,
                size_bytes: gz_layer.len() as u64,
                uncompressed_size: raw_layer.len() as u64,
                media_type: OCI_LAYER_GZIP_MEDIA_TYPE.into(),
            }],
        };

        let mut blobs = HashMap::new();
        blobs.insert(config_digest, config_bytes.clone());
        blobs.insert(layer_digest, gz_layer.clone());
        (manifest, blobs, config_bytes, gz_layer)
    }

    #[tokio::test]
    async fn loopback_proxy_serves_v2_manifest_and_verified_blobs_and_rejects_wrong_token() {
        let (manifest, blobs, config_bytes, gz_layer) = build_sample_fixture();
        let (hub_url, hub_task) = spawn_mock_hub("bn_test_token".into(), blobs).await;
        let hub_client = HubImageClient::new(hub_url, "bn_test_token".into()).unwrap();
        let proxy = LoopbackOciProxy::start(&manifest, hub_client, 64 * 1024 * 1024)
            .await
            .unwrap();

        let base = format!("http://127.0.0.1:{}", proxy.port);
        let client = reqwest::Client::builder().no_proxy().build().unwrap();

        // 1. /v2/ ping
        let ping = client.get(format!("{base}/v2/")).send().await.unwrap();
        assert_eq!(ping.status(), StatusCode::OK);
        assert_eq!(
            ping.headers()
                .get("Docker-Distribution-Api-Version")
                .unwrap(),
            "registry/2.0"
        );

        // 2. Wrong session token -> 404
        let bad_tok = client
            .get(format!(
                "{base}/v2/wrongtoken/image/manifests/{}",
                proxy.oci_manifest_digest
            ))
            .send()
            .await
            .unwrap();
        assert_eq!(bad_tok.status(), StatusCode::NOT_FOUND);

        // 3. Valid HEAD & GET manifest + digest parity
        let man_url = format!(
            "{base}/v2/{}/image/manifests/{}",
            proxy.session_token, proxy.oci_manifest_digest
        );
        let head_man = client.head(&man_url).send().await.unwrap();
        assert_eq!(head_man.status(), StatusCode::OK);
        assert_eq!(
            head_man.headers().get("Docker-Content-Digest").unwrap(),
            proxy.oci_manifest_digest.as_str()
        );
        let get_man = client.get(&man_url).send().await.unwrap();
        assert_eq!(get_man.status(), StatusCode::OK);
        let man_bytes = get_man.bytes().await.unwrap();
        assert_eq!(sha256_prefixed(&man_bytes), proxy.oci_manifest_digest);

        // 4. Unlisted blob digest -> 404
        let unknown = client
            .get(format!(
                "{base}/v2/{}/image/blobs/sha256:{}",
                proxy.session_token,
                "0".repeat(64)
            ))
            .send()
            .await
            .unwrap();
        assert_eq!(unknown.status(), StatusCode::NOT_FOUND);

        // 5. Valid config blob + layer blob (HEAD & GET)
        let cfg_url = format!(
            "{base}/v2/{}/image/blobs/{}",
            proxy.session_token, manifest.config_digest
        );
        let cfg_head = client.head(&cfg_url).send().await.unwrap();
        assert_eq!(cfg_head.status(), StatusCode::OK);
        let cfg_body = client
            .get(&cfg_url)
            .send()
            .await
            .unwrap()
            .bytes()
            .await
            .unwrap();
        assert_eq!(&cfg_body[..], &config_bytes[..]);

        let layer_url = format!(
            "{base}/v2/{}/image/blobs/{}",
            proxy.session_token, manifest.layers[0].digest
        );
        let layer_head = client.head(&layer_url).send().await.unwrap();
        assert_eq!(layer_head.status(), StatusCode::OK);
        let layer_body = client
            .get(&layer_url)
            .send()
            .await
            .unwrap()
            .bytes()
            .await
            .unwrap();
        assert_eq!(&layer_body[..], &gz_layer[..]);
        assert!(proxy.last_error().is_none());

        proxy.shutdown().await;
        hub_task.abort();
    }

    #[tokio::test]
    async fn loopback_proxy_aborts_on_corrupt_compressed_digest() {
        let (manifest, mut blobs, _, gz_layer) = build_sample_fixture();
        // Flip one byte while preserving exact compressed byte length.
        let mut tampered = gz_layer.clone();
        let mid = tampered.len() / 2;
        tampered[mid] ^= 0xff;
        blobs.insert(manifest.layers[0].digest.clone(), tampered);

        let (hub_url, hub_task) = spawn_mock_hub("bn_tok".into(), blobs).await;
        let hub_client = HubImageClient::new(hub_url, "bn_tok".into()).unwrap();
        let proxy = LoopbackOciProxy::start(&manifest, hub_client, 64 * 1024 * 1024)
            .await
            .unwrap();

        let url = format!(
            "http://127.0.0.1:{}/v2/{}/image/blobs/{}",
            proxy.port, proxy.session_token, manifest.layers[0].digest
        );
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let resp = client.get(&url).send().await.unwrap();
        assert!(resp.bytes().await.is_err());
        let err_msg = proxy.last_error().expect("proxy must record error");
        assert!(
            err_msg.contains("SHA-256") || err_msg.contains("gzip"),
            "unexpected error: {err_msg}"
        );

        proxy.shutdown().await;
        hub_task.abort();
    }

    #[tokio::test]
    async fn loopback_proxy_aborts_on_diff_id_mismatch_and_oversize_uncompressed() {
        let (mut manifest, blobs, _, _) = build_sample_fixture();
        // Compressed blob matches digest, gzip is valid, uncompressed size matches, but diff_id is wrong!
        manifest.layers[0].diff_id = format!("sha256:{}", "a".repeat(64));

        let (hub_url, hub_task) = spawn_mock_hub("bn_tok".into(), blobs.clone()).await;
        let hub_client = HubImageClient::new(hub_url.clone(), "bn_tok".into()).unwrap();
        let proxy = LoopbackOciProxy::start(&manifest, hub_client, 64 * 1024 * 1024)
            .await
            .unwrap();

        let url = format!(
            "http://127.0.0.1:{}/v2/{}/image/blobs/{}",
            proxy.port, proxy.session_token, manifest.layers[0].digest
        );
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let resp = client.get(&url).send().await.unwrap();
        assert!(resp.bytes().await.is_err());
        let err_msg = proxy.last_error().expect("proxy must record diff_id error");
        assert!(err_msg.contains("diff_id mismatch"), "got: {err_msg}");
        proxy.shutdown().await;

        // Also verify oversize uncompressed layer (gzip bomb / under-declared size) aborts immediately!
        let (mut bomb_manifest, _, _, _) = build_sample_fixture();
        bomb_manifest.layers[0].uncompressed_size = 16; // actual raw layer is ~25 KiB
        bomb_manifest.uncompressed_size_bytes = bomb_manifest.config_size + 16;
        let hub_client2 = HubImageClient::new(hub_url, "bn_tok".into()).unwrap();
        let proxy2 = LoopbackOciProxy::start(&bomb_manifest, hub_client2, 64 * 1024 * 1024)
            .await
            .unwrap();
        let url2 = format!(
            "http://127.0.0.1:{}/v2/{}/image/blobs/{}",
            proxy2.port, proxy2.session_token, bomb_manifest.layers[0].digest
        );
        let resp2 = client.get(&url2).send().await.unwrap();
        assert!(resp2.bytes().await.is_err());
        let err_msg2 = proxy2
            .last_error()
            .expect("proxy must record oversize error");
        assert!(err_msg2.contains("uncompressed limit"), "got: {err_msg2}");
        proxy2.shutdown().await;
        hub_task.abort();
    }

    #[tokio::test]
    async fn hub_image_client_fetches_manifest_and_handles_404_and_mismatch() {
        let (manifest, _, _, _) = build_sample_fixture();
        let expected = Arc::new(manifest.clone());
        let bad_digest = sha256_prefixed(b"wrong-manifest-digest");
        let poisoned_cfg_digest = sha256_prefixed(b"poisoned-config-digest");
        let mut poisoned_manifest = manifest.clone();
        poisoned_manifest.digest = poisoned_cfg_digest.clone();
        poisoned_manifest.config_digest = "berth/other:r1".into();
        let poisoned_manifest = Arc::new(poisoned_manifest);
        let app = Router::new().route(
            "/api/v1/node/images/manifests/{digest}",
            get({
                let expected = expected.clone();
                let bad_digest = bad_digest.clone();
                let poisoned_manifest = poisoned_manifest.clone();
                move |headers: axum::http::HeaderMap, Path(digest): Path<String>| {
                    let expected = expected.clone();
                    let bad_digest = bad_digest.clone();
                    let poisoned_manifest = poisoned_manifest.clone();
                    async move {
                        let auth = headers
                            .get(header::AUTHORIZATION)
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("");
                        if auth != "Bearer bn_tok" {
                            return StatusCode::UNAUTHORIZED.into_response_empty();
                        }
                        if digest == expected.digest || digest == bad_digest {
                            Response::builder()
                                .status(StatusCode::OK)
                                .header(header::CONTENT_TYPE, "application/json")
                                .body(Body::from(serde_json::to_vec(&*expected).unwrap()))
                                .unwrap()
                        } else if digest == poisoned_manifest.digest {
                            Response::builder()
                                .status(StatusCode::OK)
                                .header(header::CONTENT_TYPE, "application/json")
                                .body(Body::from(serde_json::to_vec(&*poisoned_manifest).unwrap()))
                                .unwrap()
                        } else {
                            StatusCode::NOT_FOUND.into_response_empty()
                        }
                    }
                }
            }),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let client = HubImageClient::new(format!("http://{addr}"), "bn_tok".into()).unwrap();
        let (_tx, mut rx) = watch::channel(false);

        // Happy path
        let fetched = client
            .fetch_manifest(&manifest.digest, &mut rx)
            .await
            .unwrap();
        assert_eq!(fetched.digest, manifest.digest);
        assert_eq!(fetched.config_digest, manifest.config_digest);

        // 404 returns actionable re-push message
        let missing_digest = format!("sha256:{}", "f".repeat(64));
        let err404 = client
            .fetch_manifest(&missing_digest, &mut rx)
            .await
            .unwrap_err();
        assert!(err404.to_string().contains("berth push"));

        // Mismatched digest in payload rejected
        let mismatch = client
            .fetch_manifest(&bad_digest, &mut rx)
            .await
            .unwrap_err();
        assert!(mismatch.to_string().contains("manifest digest"));

        // Invalid non-sha256 config_digest (e.g. "berth/other:r1") rejected before Docker inspect
        let bad_cfg = client
            .fetch_manifest(&poisoned_cfg_digest, &mut rx)
            .await
            .unwrap_err();
        assert!(
            bad_cfg.to_string().contains("config_digest"),
            "got: {bad_cfg}"
        );

        // Pre-cancelled aborts immediately
        let (_tx_c, mut rx_c) = watch::channel(true);
        let cancelled = client
            .fetch_manifest(&manifest.digest, &mut rx_c)
            .await
            .unwrap_err();
        assert!(cancelled.to_string().contains("cancelled"));

        handle.abort();
    }
}
