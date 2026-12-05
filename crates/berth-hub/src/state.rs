use crate::auth::{authenticate, AuthContext};
use crate::db::{AppRouteDbRecord, GatewayTarget, Store, StoreMutationError};
use crate::hub::NodeHub;
use axum::body::Body;
use axum::http::{HeaderMap, Method, Response, StatusCode};
use axum::response::IntoResponse;
use axum::Json;
use berth_common::{
    validate_sha256_digest, AgentGuardrails, AppProtocol, AppRouteView, AppView, BlobKind,
    ContainerMetric, LiveEvent, RouteKind, TrustedProxies,
};
use flate2::write::MultiGzDecoder;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet, VecDeque};
use std::io::Write;
use std::net::{IpAddr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as StdMutex, RwLock as StdRwLock, Weak};
use std::time::{Duration, Instant};
use tokio::sync::{broadcast, watch, Mutex, Semaphore};
use uuid::Uuid;

const MAX_RATE_LIMIT_ENTRIES: usize = 4_096;
const RATE_LIMIT_SWEEP_INTERVAL: Duration = Duration::from_secs(10);
const ARGON2_CONCURRENCY_LIMIT: usize = 4;

pub const MAX_UPLOADED_IMAGE_BYTES: u64 = 2048 * 1024 * 1024;
pub const MAX_DANGLING_BLOB_BYTES_PER_OWNER: u64 = 2048 * 1024 * 1024;
pub const MAX_GLOBAL_UPLOAD_SESSIONS: usize = 8;
pub const MAX_OWNER_UPLOAD_SESSIONS: usize = 4;
pub const UPLOAD_SESSION_IDLE_TTL: Duration = Duration::from_secs(15 * 60);
pub const BLOB_GRACE_PERIOD_SECS: i64 = 600;

struct RateLimitState {
    entries: HashMap<String, VecDeque<Instant>>,
    last_sweep: Instant,
}

#[derive(Clone)]
pub struct AuthRateLimiter {
    inner: Arc<StdMutex<RateLimitState>>,
}

impl Default for AuthRateLimiter {
    fn default() -> Self {
        Self {
            inner: Arc::new(StdMutex::new(RateLimitState {
                entries: HashMap::new(),
                last_sweep: Instant::now(),
            })),
        }
    }
}

impl AuthRateLimiter {
    /// Normalizes IPv6 addresses to their `/64` prefix for rate-limiting so attackers cannot
    /// rotate interface identifiers across a single `/64` allocation. Full IPs remain in audit logs.
    pub fn normalize_ip(raw_ip: &str) -> String {
        match raw_ip.trim().parse::<IpAddr>() {
            Ok(IpAddr::V4(v4)) => v4.to_string(),
            Ok(IpAddr::V6(v6)) => {
                if let Some(mapped) = v6.to_ipv4_mapped() {
                    return mapped.to_string();
                }
                let s = v6.segments();
                let prefix = Ipv6Addr::new(s[0], s[1], s[2], s[3], 0, 0, 0, 0);
                format!("{prefix}/64")
            }
            Err(_) => raw_ip.trim().to_string(),
        }
    }

    pub fn check_and_record(&self, key: &str, max_attempts: usize, window: Duration) -> bool {
        let now = Instant::now();
        let mut st = self.inner.lock().unwrap();

        if now.duration_since(st.last_sweep) >= RATE_LIMIT_SWEEP_INTERVAL {
            st.entries.retain(|_, v| {
                v.back()
                    .map(|t| now.duration_since(*t) <= window)
                    .unwrap_or(false)
            });
            st.last_sweep = now;
        }

        if !st.entries.contains_key(key) && st.entries.len() >= MAX_RATE_LIMIT_ENTRIES {
            st.entries.retain(|_, v| {
                v.back()
                    .map(|t| now.duration_since(*t) <= window)
                    .unwrap_or(false)
            });
            st.last_sweep = now;
            if st.entries.len() >= MAX_RATE_LIMIT_ENTRIES {
                if let Some(oldest_key) = st
                    .entries
                    .iter()
                    .min_by_key(|(_, v)| v.back().copied().unwrap_or(now))
                    .map(|(k, _)| k.clone())
                {
                    st.entries.remove(&oldest_key);
                }
            }
        }

        let q = st.entries.entry(key.to_string()).or_default();
        while let Some(&front) = q.front() {
            if now.duration_since(front) > window {
                q.pop_front();
            } else {
                break;
            }
        }
        if q.len() >= max_attempts {
            return false;
        }
        q.push_back(now);
        true
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.inner.lock().unwrap().entries.len()
    }
}

/// Internal visibility envelope pairing a wire `LiveEvent` with its pre-resolved authorization scope
/// so SSE subscribers filter events in memory with zero per-event SQLite queries (and never drop
/// first-deploy progress or app-deletion events).
#[derive(Debug, Clone)]
pub enum EventScope {
    AdminOnly,
    AllAuthenticated,
    Node {
        node_name: String,
    },
    App {
        app_name: String,
        node_name: String,
        owner_user_id: String,
        owner_key_id: Option<String>,
        deleted_shared_agent_ids: Vec<String>,
    },
}

#[derive(Debug, Clone)]
pub struct BroadcastEvent {
    pub event: LiveEvent,
    pub scope: EventScope,
}

/// Lock-free-read in-memory domain route cache decoupling data-plane HTTP gateway
/// lookups from the control-plane SQLite mutex.
#[derive(Clone, Default)]
pub struct DomainRouteCache {
    inner: Arc<StdRwLock<HashMap<String, GatewayTarget>>>,
}

impl DomainRouteCache {
    pub fn refresh(&self, store: &Store) {
        if let Ok(fresh) = store.list_domain_targets() {
            if let Ok(mut guard) = self.inner.write() {
                *guard = fresh;
            }
        }
    }

    pub fn lookup(&self, host: &str) -> Option<GatewayTarget> {
        let clean = host.trim().trim_end_matches('.').to_ascii_lowercase();
        self.inner
            .read()
            .ok()
            .and_then(|map| map.get(&clean).cloned())
    }
}

struct InFlightEntry {
    key_bucket: Option<String>,
    user_bucket: Option<String>,
    is_new: bool,
    memory_mb: u32,
    secondary_key_bucket: Option<(String, u32)>,
}

#[derive(Clone, Default)]
pub struct InFlightQuotas {
    inner: Arc<StdMutex<HashMap<String, InFlightEntry>>>,
}

pub struct QuotaReservation {
    tracker: InFlightQuotas,
    reservation_id: String,
}

impl Drop for QuotaReservation {
    fn drop(&mut self) {
        if let Ok(mut map) = self.tracker.inner.lock() {
            map.remove(&self.reservation_id);
        }
    }
}

pub struct QuotaReserveRequest<'a> {
    pub is_admin: bool,
    pub agent_key_id: Option<&'a str>,
    pub owner_user_id: &'a str,
    pub user_ceiling: Option<&'a AgentGuardrails>,
    pub shared_apps: &'a [String],
    pub guardrails: &'a AgentGuardrails,
    pub existing_app_id: Option<&'a str>,
    pub existing_owner_key_id: Option<&'a str>,
    pub existing_memory_mb: u32,
    pub req_mem_mb: u32,
}

impl InFlightQuotas {
    fn inflight_for_key(map: &HashMap<String, InFlightEntry>, key_id: &str) -> (u32, u32) {
        let mut inflight_new_apps = 0u32;
        let mut inflight_mem = 0u32;
        for entry in map.values() {
            if entry.key_bucket.as_deref() == Some(key_id) {
                if entry.is_new {
                    inflight_new_apps = inflight_new_apps.saturating_add(1);
                }
                inflight_mem = inflight_mem.saturating_add(entry.memory_mb);
            }
            if let Some((ref sec_key, sec_mem)) = entry.secondary_key_bucket {
                if sec_key == key_id {
                    inflight_mem = inflight_mem.saturating_add(sec_mem);
                }
            }
        }
        (inflight_new_apps, inflight_mem)
    }

    fn inflight_for_user(map: &HashMap<String, InFlightEntry>, user_id: &str) -> (u32, u32) {
        let mut inflight_new_apps = 0u32;
        let mut inflight_mem = 0u32;
        for entry in map.values() {
            if entry.user_bucket.as_deref() == Some(user_id) {
                if entry.is_new {
                    inflight_new_apps = inflight_new_apps.saturating_add(1);
                }
                inflight_mem = inflight_mem.saturating_add(entry.memory_mb);
            }
        }
        (inflight_new_apps, inflight_mem)
    }

    fn inflight_global(map: &HashMap<String, InFlightEntry>) -> (u32, u32) {
        let mut inflight_new_apps = 0u32;
        let mut inflight_mem = 0u32;
        for entry in map.values() {
            if entry.is_new {
                inflight_new_apps = inflight_new_apps.saturating_add(1);
            }
            inflight_mem = inflight_mem.saturating_add(entry.memory_mb);
        }
        (inflight_new_apps, inflight_mem)
    }

    pub fn reserve(
        &self,
        store: &Store,
        req: &QuotaReserveRequest<'_>,
    ) -> Result<QuotaReservation, (StatusCode, String)> {
        let mut map = self.inner.lock().unwrap();

        let is_new_app = req.existing_app_id.is_none();
        let mem_delta = if is_new_app {
            req.req_mem_mb
        } else {
            req.req_mem_mb.saturating_sub(req.existing_memory_mb)
        };
        let existing_is_shared_by_agent = req.agent_key_id.is_some()
            && !is_new_app
            && req.existing_owner_key_id != req.agent_key_id;

        let mut secondary_key_bucket = None;

        // 1. Harness Key quota check (when called via AgentKey).
        if let Some(aid) = req.agent_key_id {
            let (db_apps, db_mem) = store
                .resource_usage(Some(aid), req.existing_app_id)
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
            let (inflight_new_apps, inflight_mem) = Self::inflight_for_key(&map, aid);

            if is_new_app && db_apps.saturating_add(inflight_new_apps) >= req.guardrails.max_apps {
                return Err((
                    StatusCode::FORBIDDEN,
                    format!(
                        "App limit reached ({}/{} including in-flight deployments).",
                        db_apps + inflight_new_apps,
                        req.guardrails.max_apps
                    ),
                ));
            }

            if existing_is_shared_by_agent {
                if mem_delta > 0 {
                    // Enforce positive memory increases against the collaborator's total accessible
                    // memory footprint (owned + shared apps) so sequential shared-app inflation
                    // cannot bypass `max_total_memory_mb`.
                    let (accessible_mem, _) = store
                        .accessible_resource_usage(aid, req.shared_apps, req.existing_app_id)
                        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
                    let projected_caller = accessible_mem
                        .saturating_add(inflight_mem)
                        .saturating_add(req.req_mem_mb);
                    if projected_caller > req.guardrails.max_total_memory_mb {
                        return Err((
                            StatusCode::FORBIDDEN,
                            format!(
                                "Total memory limit exceeded when increasing shared app memory ({projected_caller} > pool {} MB).",
                                req.guardrails.max_total_memory_mb
                            ),
                        ));
                    }
                    // Also enforce against the owning agent key's pool (even if revoked/expired).
                    if let Some(owner_id) = req.existing_owner_key_id {
                        if let Some(owner_key) = store
                            .get_agent_key_by_id(owner_id)
                            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
                        {
                            let (_, owner_db_mem) = store
                                .resource_usage(Some(owner_id), req.existing_app_id)
                                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
                            let (_, owner_inflight_mem) = Self::inflight_for_key(&map, owner_id);
                            let owner_projected = owner_db_mem
                                .saturating_add(owner_inflight_mem)
                                .saturating_add(req.req_mem_mb);
                            if owner_projected > owner_key.guardrails.max_total_memory_mb {
                                return Err((
                                    StatusCode::FORBIDDEN,
                                    format!(
                                        "Owning agent key's total memory limit would be exceeded ({owner_projected} > {} MB).",
                                        owner_key.guardrails.max_total_memory_mb
                                    ),
                                ));
                            }
                        }
                        secondary_key_bucket = Some((owner_id.to_string(), mem_delta));
                    }
                }
            } else {
                let projected_mem = db_mem
                    .saturating_add(inflight_mem)
                    .saturating_add(req.req_mem_mb);
                if projected_mem > req.guardrails.max_total_memory_mb {
                    return Err((
                        StatusCode::FORBIDDEN,
                        format!(
                            "Total memory limit exceeded: {} + {} > {} MB (including in-flight deployments).",
                            db_mem + inflight_mem,
                            req.req_mem_mb,
                            req.guardrails.max_total_memory_mb
                        ),
                    ));
                }
            }
        } else if req.is_admin {
            // Hub Admin is never blocked by a user or key's lower memory pool, only global sanity caps.
            let (db_apps, db_mem) = store
                .resource_usage(None, req.existing_app_id)
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
            let (inflight_new_apps, inflight_mem) = Self::inflight_global(&map);
            if is_new_app && db_apps.saturating_add(inflight_new_apps) >= req.guardrails.max_apps {
                return Err((
                    StatusCode::FORBIDDEN,
                    format!(
                        "App limit reached ({}/{} including in-flight deployments).",
                        db_apps + inflight_new_apps,
                        req.guardrails.max_apps
                    ),
                ));
            }
            let projected_mem = db_mem
                .saturating_add(inflight_mem)
                .saturating_add(req.req_mem_mb);
            if projected_mem > req.guardrails.max_total_memory_mb {
                return Err((
                    StatusCode::FORBIDDEN,
                    format!(
                        "Total memory limit exceeded: {} + {} > {} MB (including in-flight deployments).",
                        db_mem + inflight_mem,
                        req.req_mem_mb,
                        req.guardrails.max_total_memory_mb
                    ),
                ));
            }
            if mem_delta > 0 {
                if let Some(owner_id) = req.existing_owner_key_id {
                    secondary_key_bucket = Some((owner_id.to_string(), mem_delta));
                }
            }
        } else {
            // UserSession: if raising memory on an app owned by one of their Harness Keys,
            // track the delta in that key's secondary bucket while in-flight.
            if mem_delta > 0 {
                if let Some(owner_id) = req.existing_owner_key_id {
                    secondary_key_bucket = Some((owner_id.to_string(), mem_delta));
                }
            }
        }

        // 2. Cumulative User ceiling check (applies to UserSession AND every Harness Key owned by a User).
        if let Some(user_ceil) = req.user_ceiling {
            let (user_db_apps, user_db_mem) = store
                .user_resource_usage(req.owner_user_id, req.existing_app_id)
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
            let (user_inflight_new, user_inflight_mem) =
                Self::inflight_for_user(&map, req.owner_user_id);

            if is_new_app && user_db_apps.saturating_add(user_inflight_new) >= user_ceil.max_apps {
                return Err((
                    StatusCode::FORBIDDEN,
                    format!(
                        "User app limit reached ({}/{} including in-flight deployments).",
                        user_db_apps + user_inflight_new,
                        user_ceil.max_apps
                    ),
                ));
            }
            let user_projected = user_db_mem
                .saturating_add(user_inflight_mem)
                .saturating_add(req.req_mem_mb);
            if user_projected > user_ceil.max_total_memory_mb {
                return Err((
                    StatusCode::FORBIDDEN,
                    format!(
                        "User total memory limit exceeded: {} + {} > {} MB (including in-flight deployments).",
                        user_db_mem + user_inflight_mem,
                        req.req_mem_mb,
                        user_ceil.max_total_memory_mb
                    ),
                ));
            }
        }

        let reservation_id = Uuid::new_v4().to_string();
        map.insert(
            reservation_id.clone(),
            InFlightEntry {
                key_bucket: req.agent_key_id.map(ToString::to_string),
                user_bucket: Some(req.owner_user_id.to_string()),
                is_new: is_new_app,
                memory_mb: mem_delta,
                secondary_key_bucket,
            },
        );
        Ok(QuotaReservation {
            tracker: self.clone(),
            reservation_id,
        })
    }
}

pub struct AllocPlanContext<'a> {
    pub app_id: &'a str,
    pub app_name: &'a str,
    pub owner_user_id: &'a str,
    pub owner_agent_id: Option<&'a str>,
    pub caller_agent_id: Option<&'a str>,
    pub caller_shared_apps: &'a [String],
    pub existing_port_count: usize,
}

pub struct InFlightAllocSnapshot<'a> {
    pub used_ports: &'a HashSet<(u16, bool)>,
    pub used_domains: &'a HashSet<String>,
    pub owner_agent_ports: usize,
    pub caller_agent_ports: usize,
    pub owner_user_ports: usize,
}

struct InFlightAllocEntry {
    app_id: String,
    app_name: String,
    owner_user_id: String,
    owner_agent_id: Option<String>,
    caller_agent_id: Option<String>,
    ports: Vec<(u16, bool)>,
    port_delta: usize,
    domains: Vec<String>,
}

/// Atomically serializes public port-pool and wildcard domain planning across concurrent
/// deployments of different apps and gateway updates, holding reservations in memory until
/// `Store::commit_deploy` finishes or the deployment aborts.
#[derive(Clone, Default)]
pub struct InFlightAllocations {
    inner: Arc<StdMutex<HashMap<String, InFlightAllocEntry>>>,
}

pub struct AllocationReservation {
    tracker: InFlightAllocations,
    reservation_id: String,
}

impl Drop for AllocationReservation {
    fn drop(&mut self) {
        if let Ok(mut map) = self.tracker.inner.lock() {
            map.remove(&self.reservation_id);
        }
    }
}

impl InFlightAllocations {
    pub fn plan_and_reserve<F>(
        &self,
        ctx: &AllocPlanContext<'_>,
        plan_fn: F,
    ) -> Result<(Vec<AppRouteDbRecord>, AllocationReservation), ApiErr>
    where
        F: FnOnce(&InFlightAllocSnapshot<'_>) -> Result<Vec<AppRouteDbRecord>, ApiErr>,
    {
        let mut map = self.inner.lock().unwrap();
        let mut used_ports = HashSet::new();
        let mut used_domains = HashSet::new();
        let mut owner_agent_ports = 0usize;
        let mut caller_agent_ports = 0usize;
        let mut owner_user_ports = 0usize;
        for entry in map.values() {
            if entry.app_id != ctx.app_id {
                for &p in &entry.ports {
                    used_ports.insert(p);
                }
                for d in &entry.domains {
                    used_domains.insert(d.clone());
                }
                if entry.owner_user_id == ctx.owner_user_id {
                    owner_user_ports = owner_user_ports.saturating_add(entry.port_delta);
                }
                if ctx.owner_agent_id.is_some()
                    && entry.owner_agent_id.as_deref() == ctx.owner_agent_id
                {
                    owner_agent_ports = owner_agent_ports.saturating_add(entry.port_delta);
                }
                if let Some(caller_aid) = ctx.caller_agent_id {
                    let affects_caller = entry.caller_agent_id.as_deref() == Some(caller_aid)
                        || entry.owner_agent_id.as_deref() == Some(caller_aid)
                        || ctx.caller_shared_apps.iter().any(|s| s == &entry.app_name);
                    if affects_caller {
                        caller_agent_ports = caller_agent_ports.saturating_add(entry.port_delta);
                    }
                }
            }
        }

        let snapshot = InFlightAllocSnapshot {
            used_ports: &used_ports,
            used_domains: &used_domains,
            owner_agent_ports,
            caller_agent_ports,
            owner_user_ports,
        };
        let routes = plan_fn(&snapshot)?;
        let mut ports = Vec::new();
        let mut domains = Vec::new();
        for r in &routes {
            if r.kind == RouteKind::Port && r.public_port > 0 {
                ports.push((r.public_port, r.protocol == AppProtocol::Udp));
            }
            if r.kind == RouteKind::Domain {
                if let Some(ref dom) = r.domain {
                    if !dom.is_empty() {
                        domains.push(dom.clone());
                    }
                }
            }
        }
        let port_delta = ports.len().saturating_sub(ctx.existing_port_count);

        let reservation_id = Uuid::new_v4().to_string();
        map.insert(
            reservation_id.clone(),
            InFlightAllocEntry {
                app_id: ctx.app_id.to_string(),
                app_name: ctx.app_name.to_string(),
                owner_user_id: ctx.owner_user_id.to_string(),
                owner_agent_id: ctx.owner_agent_id.map(ToString::to_string),
                caller_agent_id: ctx.caller_agent_id.map(ToString::to_string),
                ports,
                port_delta,
                domains,
            },
        );
        Ok((
            routes,
            AllocationReservation {
                tracker: self.clone(),
                reservation_id,
            },
        ))
    }

    /// Runs a gateway settings validation + DB commit while holding the in-flight allocation lock
    /// so shrinking the port pool or clearing/changing the base domain cannot race with an active deploy.
    pub fn with_gateway_guard<F>(&self, check_and_commit: F) -> Result<(), ApiErr>
    where
        F: FnOnce(&HashSet<(u16, bool)>, usize) -> Result<(), ApiErr>,
    {
        let map = self.inner.lock().unwrap();
        let mut inflight_ports = HashSet::new();
        let mut inflight_domain_count = 0usize;
        for entry in map.values() {
            for &p in &entry.ports {
                inflight_ports.insert(p);
            }
            inflight_domain_count = inflight_domain_count.saturating_add(entry.domains.len());
        }
        check_and_commit(&inflight_ports, inflight_domain_count)
    }
}

/// Internal live bind state of TCP and UDP port-mode listeners used to enrich `AppRouteView`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortBindState {
    pub port: u16,
    pub bound: bool,
    pub error: Option<String>,
}

#[derive(Clone, Default)]
pub struct PortListenerRegistry {
    // Key: (port, is_udp)
    inner: Arc<StdMutex<HashMap<(u16, bool), PortBindState>>>,
}

impl PortListenerRegistry {
    /// Updates all bind states for one transport (`is_udp`) and returns `true` if anything changed.
    pub fn set_transport_statuses(&self, is_udp: bool, items: Vec<PortBindState>) -> bool {
        let Ok(mut map) = self.inner.lock() else {
            return false;
        };
        let prev: HashMap<(u16, bool), PortBindState> = map
            .iter()
            .filter(|(&(_, udp), _)| udp == is_udp)
            .map(|(&k, v)| (k, v.clone()))
            .collect();
        let next: HashMap<(u16, bool), PortBindState> = items
            .into_iter()
            .map(|st| ((st.port, is_udp), st))
            .collect();
        if prev == next {
            return false;
        }
        map.retain(|&(_, udp), _| udp != is_udp);
        for (k, v) in next {
            map.insert(k, v);
        }
        true
    }

    pub fn snapshot(&self) -> HashMap<(u16, bool), PortBindState> {
        self.inner.lock().map(|m| m.clone()).unwrap_or_default()
    }
}

/// Streaming SHA-256 writer with a hard uncompressed byte ceiling to abort gzip bombs mid-chunk.
pub struct BoundedSha256Writer {
    pub hasher: Sha256,
    pub written: u64,
    pub max_bytes: u64,
    pub overflowed: bool,
}

impl BoundedSha256Writer {
    pub fn new(max_bytes: u64) -> Self {
        Self {
            hasher: Sha256::new(),
            written: 0,
            max_bytes,
            overflowed: false,
        }
    }
}

impl Write for BoundedSha256Writer {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let next = self.written.saturating_add(buf.len() as u64);
        if next > self.max_bytes {
            self.overflowed = true;
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "decompressed layer exceeds maximum allowed image size",
            ));
        }
        self.hasher.update(buf);
        self.written = next;
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

pub struct UploadSession {
    pub expected_digest: String,
    pub kind: BlobKind,
    pub total_size: u64,
    pub offset: u64,
    pub temp_path: PathBuf,
    pub file: Option<std::fs::File>,
    pub compressed_hasher: Sha256,
    pub gzip_decoder: Option<MultiGzDecoder<BoundedSha256Writer>>,
    pub last_activity: Instant,
    pub committed: bool,
}

impl Drop for UploadSession {
    fn drop(&mut self) {
        self.file.take();
        if !self.committed {
            let _ = std::fs::remove_file(&self.temp_path);
        }
    }
}

pub struct UploadSessionSlot {
    pub owner_key_id: String,
    pub owner_user_id: String,
    pub total_size: u64,
    pub initializing: AtomicBool,
    pub inner: Arc<StdMutex<Option<UploadSession>>>,
}

pub struct UploadReserveRequest<'a> {
    pub upload_id: String,
    pub owner_key_id: &'a str,
    pub owner_user_id: &'a str,
    pub cumulative_by_user: bool,
    pub total_size: u64,
    pub max_global_sessions: usize,
    pub max_owner_sessions: usize,
    pub max_dangling_bytes: u64,
}

/// RAII reservation guard returned by `UploadSessionRegistry::try_reserve_slot`.
/// Automatically removes the reserved slot if dropped before `activate(...)` (e.g. `.part` creation error).
pub struct ReservedUploadSlot {
    registry: UploadSessionRegistry,
    upload_id: String,
    slot: Arc<UploadSessionSlot>,
    activated: bool,
}

impl ReservedUploadSlot {
    pub fn activate(mut self, session: UploadSession) {
        if let Ok(mut guard) = self.slot.inner.lock() {
            *guard = Some(session);
        }
        self.slot.initializing.store(false, Ordering::Release);
        self.activated = true;
    }
}

impl Drop for ReservedUploadSlot {
    fn drop(&mut self) {
        if !self.activated {
            self.registry.remove(&self.upload_id);
        }
    }
}

#[derive(Clone, Default)]
pub struct UploadSessionRegistry {
    sessions: Arc<StdMutex<HashMap<String, Arc<UploadSessionSlot>>>>,
}

impl UploadSessionRegistry {
    fn reap_idle_locked(map: &mut HashMap<String, Arc<UploadSessionSlot>>) {
        let now = Instant::now();
        map.retain(|_, slot| {
            if slot.initializing.load(Ordering::Acquire) {
                return true;
            }
            let Ok(guard) = slot.inner.try_lock() else {
                // Currently active in a chunk/complete call; keep.
                return true;
            };
            match guard.as_ref() {
                Some(sess) => now.duration_since(sess.last_activity) <= UPLOAD_SESSION_IDLE_TTL,
                None => false,
            }
        });
    }

    /// Atomically reaps idle sessions, checks global/owner concurrency and dangling byte quotas
    /// (cumulatively across all keys of a non-admin User when `cumulative_by_user` is true),
    /// and reserves a slot before `.part` file creation.
    pub fn try_reserve_slot<F>(
        &self,
        req: UploadReserveRequest<'_>,
        dangling_bytes_fn: F,
    ) -> Result<ReservedUploadSlot, ApiErr>
    where
        F: FnOnce() -> Result<u64, ApiErr>,
    {
        let mut map = self.sessions.lock().unwrap();
        Self::reap_idle_locked(&mut map);

        if map.len() >= req.max_global_sessions {
            return Err(ApiErr(
                StatusCode::TOO_MANY_REQUESTS,
                "Too many concurrent blob uploads on this Hub. Retry shortly.".into(),
            ));
        }

        let mut owner_count = 0usize;
        let mut active_owner_bytes = 0u64;
        for slot in map.values() {
            let matches_owner = if req.cumulative_by_user {
                slot.owner_user_id == req.owner_user_id
            } else {
                slot.owner_key_id == req.owner_key_id
            };
            if matches_owner {
                owner_count += 1;
                active_owner_bytes = active_owner_bytes.saturating_add(slot.total_size);
            }
        }
        if owner_count >= req.max_owner_sessions {
            return Err(ApiErr(
                StatusCode::TOO_MANY_REQUESTS,
                if req.cumulative_by_user {
                    "Too many concurrent blob uploads for this user account. Retry shortly.".into()
                } else {
                    "Too many concurrent blob uploads for this credential. Retry shortly.".into()
                },
            ));
        }

        let dangling = dangling_bytes_fn()?;
        if dangling
            .saturating_add(active_owner_bytes)
            .saturating_add(req.total_size)
            > req.max_dangling_bytes
        {
            return Err(ApiErr(
                StatusCode::PAYLOAD_TOO_LARGE,
                "Uncommitted blob upload quota (2048 MiB) exceeded. Commit or abort pending uploads first."
                    .into(),
            ));
        }

        let slot = Arc::new(UploadSessionSlot {
            owner_key_id: req.owner_key_id.to_string(),
            owner_user_id: req.owner_user_id.to_string(),
            total_size: req.total_size,
            initializing: AtomicBool::new(true),
            inner: Arc::new(StdMutex::new(None)),
        });
        map.insert(req.upload_id.clone(), slot.clone());
        Ok(ReservedUploadSlot {
            registry: self.clone(),
            upload_id: req.upload_id,
            slot,
            activated: false,
        })
    }

    pub fn get(&self, upload_id: &str) -> Option<Arc<UploadSessionSlot>> {
        self.sessions.lock().ok()?.get(upload_id).cloned()
    }

    pub fn remove(&self, upload_id: &str) -> Option<Arc<UploadSessionSlot>> {
        self.sessions.lock().ok()?.remove(upload_id)
    }
}

#[derive(Clone, Debug)]
pub struct InFlightPin {
    pub node_id: String,
    pub manifest_digest: String,
    pub blob_digests: Vec<String>,
}

#[derive(Clone, Default)]
pub struct InFlightImagePins {
    inner: Arc<StdRwLock<HashMap<String, InFlightPin>>>,
}

pub struct ImagePinGuard {
    pins: InFlightImagePins,
    pin_id: String,
}

impl Drop for ImagePinGuard {
    fn drop(&mut self) {
        if let Ok(mut map) = self.pins.inner.write() {
            map.remove(&self.pin_id);
        }
    }
}

impl InFlightImagePins {
    pub fn pin(
        &self,
        node_id: String,
        manifest_digest: String,
        blob_digests: Vec<String>,
    ) -> ImagePinGuard {
        let pin_id = Uuid::new_v4().to_string();
        if let Ok(mut map) = self.inner.write() {
            map.insert(
                pin_id.clone(),
                InFlightPin {
                    node_id,
                    manifest_digest,
                    blob_digests,
                },
            );
        }
        ImagePinGuard {
            pins: self.clone(),
            pin_id,
        }
    }

    pub fn is_manifest_pinned_for_node(&self, node_id: &str, manifest_digest: &str) -> bool {
        self.inner
            .read()
            .map(|map| {
                map.values()
                    .any(|p| p.node_id == node_id && p.manifest_digest == manifest_digest)
            })
            .unwrap_or(false)
    }

    pub fn is_blob_pinned_for_node(&self, node_id: &str, blob_digest: &str) -> bool {
        self.inner
            .read()
            .map(|map| {
                map.values().any(|p| {
                    p.node_id == node_id && p.blob_digests.iter().any(|d| d == blob_digest)
                })
            })
            .unwrap_or(false)
    }

    pub fn all_pinned_blob_digests(&self) -> HashSet<String> {
        let mut out = HashSet::new();
        if let Ok(map) = self.inner.read() {
            for pin in map.values() {
                for d in &pin.blob_digests {
                    out.insert(d.clone());
                }
            }
        }
        out
    }
}

/// Resolves a strictly validated SHA-256 digest (`sha256:<64-hex>`) to its sharded on-disk blob path.
pub fn blob_file_path(blobs_dir: &Path, digest: &str) -> anyhow::Result<PathBuf> {
    let valid = validate_sha256_digest(digest).map_err(|e| anyhow::anyhow!(e.to_string()))?;
    let hex = &valid["sha256:".len()..];
    Ok(blobs_dir.join("sha256").join(&hex[..2]).join(hex))
}

/// Initializes `<blobs_dir>/sha256` and wipes stale `<blobs_dir>/tmp` partial uploads on startup.
pub fn prepare_blobs_dir(blobs_dir: &Path) -> std::io::Result<()> {
    let sha_dir = blobs_dir.join("sha256");
    let tmp_dir = blobs_dir.join("tmp");
    if tmp_dir.exists() {
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }
    std::fs::create_dir_all(&sha_dir)?;
    std::fs::create_dir_all(&tmp_dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for dir in [blobs_dir, &sha_dir, &tmp_dir] {
            let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
        }
    }
    Ok(())
}

#[derive(Clone)]
pub struct AppState {
    pub store: Store,
    pub hub: NodeHub,
    pub secure_cookies: bool,
    pub keep_releases: usize,
    pub app_locks: Arc<Mutex<HashMap<String, Weak<Mutex<()>>>>>,
    pub auth_limiter: AuthRateLimiter,
    pub argon2_slots: Arc<Semaphore>,
    pub inflight_quotas: InFlightQuotas,
    pub inflight_allocations: InFlightAllocations,
    pub events_tx: broadcast::Sender<BroadcastEvent>,
    pub hub_listen: String,
    pub gateway_listen: String,
    pub reserved_ports: Vec<u16>,
    pub trusted_proxies: TrustedProxies,
    pub domain_routes: DomainRouteCache,
    // Keyed by node_id -> app_name -> ContainerMetric
    pub live_metrics: Arc<StdMutex<HashMap<String, HashMap<String, ContainerMetric>>>>,
    pub port_registry: PortListenerRegistry,
    pub port_notify_tx: watch::Sender<u64>,
    pub auth_epoch_tx: watch::Sender<u64>,
    pub commit_mutex: Arc<StdMutex<()>>,
    /// Serializes compute-node join-token rotation/deletion (`rotate_node_token`, `delete_node`)
    /// against WebSocket upgrade registration (`handle_node_socket`, `handle_node_tunnel_socket`)
    /// so an in-flight upgrade authenticated with a revoked/deleted token cannot register after
    /// `hub.kick()` has completed.
    /// Lock order: `node_lifecycle_mutex` -> `commit_mutex` (never held across `.await`) -> `store.conn` / `NodeHub`.
    pub node_lifecycle_mutex: Arc<Mutex<()>>,
    pub blobs_dir: PathBuf,
    pub image_cache_bytes: u64,
    pub max_uploaded_image_bytes: u64,
    pub upload_sessions: UploadSessionRegistry,
    pub in_flight_image_pins: InFlightImagePins,
    pub gc_mutex: Arc<StdMutex<()>>,
    pub shutdown_rx: watch::Receiver<bool>,
}

impl AppState {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        store: Store,
        hub: NodeHub,
        secure_cookies: bool,
        hub_listen: String,
        gateway_listen: String,
        reserved_ports: Vec<u16>,
        trusted_proxies: TrustedProxies,
        blobs_dir: PathBuf,
        image_cache_bytes: u64,
        shutdown_rx: watch::Receiver<bool>,
    ) -> Self {
        let _ = prepare_blobs_dir(&blobs_dir);
        let (events_tx, _) = broadcast::channel(512);
        let (port_notify_tx, _) = watch::channel(0u64);
        let (auth_epoch_tx, _) = watch::channel(0u64);
        let domain_routes = DomainRouteCache::default();
        domain_routes.refresh(&store);
        Self {
            store,
            hub,
            secure_cookies,
            keep_releases: 3,
            app_locks: Arc::new(Mutex::new(HashMap::new())),
            auth_limiter: AuthRateLimiter::default(),
            argon2_slots: Arc::new(Semaphore::new(ARGON2_CONCURRENCY_LIMIT)),
            inflight_quotas: InFlightQuotas::default(),
            inflight_allocations: InFlightAllocations::default(),
            events_tx,
            hub_listen,
            gateway_listen,
            reserved_ports,
            trusted_proxies,
            domain_routes,
            live_metrics: Arc::new(StdMutex::new(HashMap::new())),
            port_registry: PortListenerRegistry::default(),
            port_notify_tx,
            auth_epoch_tx,
            commit_mutex: Arc::new(StdMutex::new(())),
            node_lifecycle_mutex: Arc::new(Mutex::new(())),
            blobs_dir,
            image_cache_bytes,
            max_uploaded_image_bytes: MAX_UPLOADED_IMAGE_BYTES,
            upload_sessions: UploadSessionRegistry::default(),
            in_flight_image_pins: InFlightImagePins::default(),
            gc_mutex: Arc::new(StdMutex::new(())),
            shutdown_rx,
        }
    }

    pub fn authenticate(&self, method: &Method, headers: &HeaderMap) -> ApiResult<AuthContext> {
        authenticate(
            &self.store,
            &self.trusted_proxies,
            self.secure_cookies,
            method,
            headers,
        )
        .map_err(Into::into)
    }

    pub fn emit_scoped(&self, event: LiveEvent, scope: EventScope) {
        let _ = self.events_tx.send(BroadcastEvent { event, scope });
    }

    pub fn emit_admin(&self, event: LiveEvent) {
        self.emit_scoped(event, EventScope::AdminOnly);
    }

    pub fn emit_all(&self, event: LiveEvent) {
        self.emit_scoped(event, EventScope::AllAuthenticated);
    }

    pub fn emit_node(&self, node_name: String, online: bool) {
        self.emit_scoped(
            LiveEvent::NodeUpdated {
                node_name: node_name.clone(),
                online,
            },
            EventScope::Node { node_name },
        );
    }

    pub fn emit_app(
        &self,
        event: LiveEvent,
        app_name: String,
        node_name: String,
        owner_user_id: String,
        owner_key_id: Option<String>,
        deleted_shared_agent_ids: Vec<String>,
    ) {
        self.emit_scoped(
            event,
            EventScope::App {
                app_name,
                node_name,
                owner_user_id,
                owner_key_id,
                deleted_shared_agent_ids,
            },
        );
    }

    pub fn refresh_domain_routes(&self) {
        self.domain_routes.refresh(&self.store);
    }

    pub fn subscribe_port_notify(&self) -> watch::Receiver<u64> {
        self.port_notify_tx.subscribe()
    }

    pub fn notify_port_gateways(&self) {
        self.port_notify_tx.send_modify(|gen| {
            *gen = gen.wrapping_add(1);
        });
    }

    pub fn subscribe_auth_epoch(&self) -> watch::Receiver<u64> {
        self.auth_epoch_tx.subscribe()
    }

    pub fn notify_auth_changed(&self) {
        self.auth_epoch_tx.send_modify(|gen| {
            *gen = gen.wrapping_add(1);
        });
    }

    pub fn cached_live_ip(
        &self,
        node_id: &str,
        app_name: &str,
        release_id: &str,
    ) -> Option<String> {
        let by_node = self.live_metrics.lock().ok()?;
        let metric = by_node.get(node_id)?.get(app_name)?;
        if !release_id.is_empty()
            && !metric.release_id.is_empty()
            && metric.release_id != release_id
        {
            return None;
        }
        metric.live_ip.clone()
    }

    pub fn update_node_metrics(&self, node_id: &str, metrics: Vec<ContainerMetric>) {
        if let Ok(mut by_node) = self.live_metrics.lock() {
            let mut node_map: HashMap<String, ContainerMetric> = HashMap::new();
            for m in metrics {
                let replace = match node_map.get(&m.app_name) {
                    None => true,
                    Some(existing) => {
                        let m_running = m.state == "running";
                        let ex_running = existing.state == "running";
                        if m_running != ex_running {
                            m_running
                        } else {
                            m.release_id >= existing.release_id
                        }
                    }
                };
                if replace {
                    node_map.insert(m.app_name.clone(), m);
                }
            }
            by_node.insert(node_id.to_string(), node_map);
        }
        self.emit_all(LiveEvent::MetricsUpdated);
    }

    pub fn clear_node_metrics(&self, node_id: &str) {
        let removed = self
            .live_metrics
            .lock()
            .map(|mut map| map.remove(node_id).is_some())
            .unwrap_or(false);
        if removed {
            self.emit_all(LiveEvent::MetricsUpdated);
        }
    }

    pub fn clear_metric(&self, app_name: &str) {
        if let Ok(mut by_node) = self.live_metrics.lock() {
            for node_map in by_node.values_mut() {
                node_map.remove(app_name);
            }
        }
    }

    pub fn enrich_routes(&self, routes: Vec<AppRouteView>) -> Vec<AppRouteView> {
        let listeners = self.port_registry.snapshot();
        routes
            .into_iter()
            .map(|mut r| {
                if r.kind == RouteKind::Port && r.app_status == "running" {
                    let is_udp = r.protocol == AppProtocol::Udp;
                    if let Some(st) = listeners.get(&(r.public_port, is_udp)) {
                        r.bound = Some(st.bound);
                        r.error = st.error.clone();
                    }
                }
                r
            })
            .collect()
    }

    pub fn enrich_app(&self, mut view: AppView) -> AppView {
        if let Ok(by_node) = self.live_metrics.lock() {
            if let Some(m) = by_node.get(&view.node_id).and_then(|nm| nm.get(&view.name)) {
                let matches_active = m.release_id.is_empty()
                    || view.active_release.as_deref() == Some(m.release_id.as_str());
                if matches_active {
                    view.live_state = m.state.clone();
                    view.live_cpu_percent = m.cpu_percent;
                    view.live_memory_mb = m.memory_usage_mb;
                }
            }
        }
        if view.live_state.is_empty() {
            view.live_state = view.status.clone();
        }
        view.routes = self.enrich_routes(view.routes);
        view
    }

    /// Acquires a weak-referenced per-app lock, pruning dead entries so arbitrary app name
    /// lookups can never grow `app_locks` unboundedly.
    pub async fn lock_app(&self, name: &str) -> Arc<Mutex<()>> {
        let mut map = self.app_locks.lock().await;
        map.retain(|_, weak| weak.strong_count() > 0);
        if let Some(existing) = map.get(name).and_then(Weak::upgrade) {
            return existing;
        }
        let lock = Arc::new(Mutex::new(()));
        map.insert(name.to_string(), Arc::downgrade(&lock));
        lock
    }
}

pub struct ApiErr(pub StatusCode, pub String);

impl IntoResponse for ApiErr {
    fn into_response(self) -> Response<Body> {
        (self.0, Json(json!({ "error": self.1 }))).into_response()
    }
}

impl From<(StatusCode, String)> for ApiErr {
    fn from(v: (StatusCode, String)) -> Self {
        Self(v.0, v.1)
    }
}

impl From<berth_common::ValidationError> for ApiErr {
    fn from(e: berth_common::ValidationError) -> Self {
        Self(StatusCode::BAD_REQUEST, e.to_string())
    }
}

impl From<StoreMutationError> for ApiErr {
    fn from(e: StoreMutationError) -> Self {
        match e {
            StoreMutationError::BadRequest(msg) => Self(StatusCode::BAD_REQUEST, msg),
            StoreMutationError::NotFound(msg) => Self(StatusCode::NOT_FOUND, msg),
            StoreMutationError::Conflict(msg) => Self(StatusCode::CONFLICT, msg),
            StoreMutationError::Internal(err) => {
                Self(StatusCode::INTERNAL_SERVER_ERROR, format!("{err:#}"))
            }
        }
    }
}

impl From<anyhow::Error> for ApiErr {
    fn from(e: anyhow::Error) -> Self {
        Self(StatusCode::INTERNAL_SERVER_ERROR, format!("{e:#}"))
    }
}

pub type ApiResult<T> = Result<T, ApiErr>;
