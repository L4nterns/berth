use crate::db::{AgentKeyRecord, OwnerRecord, Store};
use axum::http::{header, HeaderMap, Method, StatusCode};
use berth_common::{AccessLevel, AgentGuardrails, TrustedProxies, NO_ALLOWED_NODES_SENTINEL};
use std::net::{IpAddr, SocketAddr};

/// Request extension populated by `record_peer_address` middleware with the TCP peer socket address
/// (when served over a real listener via Axum `ConnectInfo<SocketAddr>`).
#[derive(Debug, Clone, Copy)]
pub struct PeerAddr(pub Option<SocketAddr>);

const SESSION_COOKIE_HTTP: &str = "berth_session";
const SESSION_COOKIE_HTTPS: &str = "__Host-berth_session";
const MAX_SESSION_COOKIES_TO_CHECK: usize = 8;

/// Re-verifies the calling Owner session or Agent Key directly against SQLite, returning
/// a fresh `AuthContext` reflecting any revocation, rotation, expiry, access downgrade,
/// or guardrail/scope change that occurred while waiting on an async lock (such as `app_lock`).
pub fn reload_live_auth_context(
    store: &Store,
    ctx: &AuthContext,
) -> Result<AuthContext, (StatusCode, String)> {
    match &ctx.principal {
        Principal::OwnerSession { session_token, .. } => {
            let owner = store
                .authenticate_session(session_token)
                .map_err(|e| {
                    (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        format!("Failed to re-verify owner session: {e}"),
                    )
                })?
                .ok_or_else(|| {
                    (
                        StatusCode::UNAUTHORIZED,
                        "Owner session expired or was revoked.".into(),
                    )
                })?;
            Ok(AuthContext {
                principal: Principal::OwnerSession {
                    session_token: session_token.clone(),
                    owner,
                },
                remote_ip: ctx.remote_ip.clone(),
            })
        }
        Principal::AgentKey { key, .. } => {
            let (fresh_key, owner_username) = store
                .get_active_agent_key_for_token(&key.id, &key.token_hash)
                .map_err(|e| {
                    (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        format!("Failed to re-verify agent key: {e}"),
                    )
                })?
                .ok_or_else(|| {
                    (
                        StatusCode::UNAUTHORIZED,
                        "Agent key was revoked, rotated, or expired.".into(),
                    )
                })?;
            Ok(AuthContext {
                principal: Principal::AgentKey {
                    key: fresh_key,
                    owner_username,
                },
                remote_ip: ctx.remote_ip.clone(),
            })
        }
    }
}

/// Returns `__Host-berth_session` under HTTPS (eliminating sibling-subdomain cookie tossing)
/// and `berth_session` only under plain-HTTP local development.
pub fn session_cookie_name(secure_cookies: bool) -> &'static str {
    if secure_cookies {
        SESSION_COOKIE_HTTPS
    } else {
        SESSION_COOKIE_HTTP
    }
}

/// Explicit access target distinguishing creating a new app from operating on an existing app.
#[derive(Debug, Clone, Copy)]
pub enum AppTarget<'a> {
    New,
    Existing { owner_key_id: Option<&'a str> },
}

#[derive(Clone)]
pub enum Principal {
    OwnerSession {
        session_token: String,
        owner: OwnerRecord,
    },
    AgentKey {
        key: AgentKeyRecord,
        owner_username: String,
    },
}

#[derive(Clone)]
pub struct AuthContext {
    pub principal: Principal,
    pub remote_ip: String,
}

impl AuthContext {
    pub fn key_expired(&self) -> bool {
        matches!(&self.principal, Principal::AgentKey { key, .. } if key.is_expired())
    }

    pub fn is_owner(&self) -> bool {
        matches!(self.principal, Principal::OwnerSession { .. })
    }

    pub fn username(&self) -> &str {
        match &self.principal {
            Principal::OwnerSession { owner, .. } => owner.username.as_str(),
            Principal::AgentKey { owner_username, .. } => owner_username.as_str(),
        }
    }

    pub fn principal_type(&self) -> &'static str {
        match &self.principal {
            Principal::OwnerSession { .. } => "owner",
            Principal::AgentKey { .. } => "agent",
        }
    }

    pub fn actor_label(&self) -> String {
        match &self.principal {
            Principal::OwnerSession { owner, .. } => owner.username.clone(),
            Principal::AgentKey { key, .. } => format!("agent:{}", key.name),
        }
    }

    pub fn deployed_by_label(&self) -> String {
        match &self.principal {
            Principal::OwnerSession { owner, .. } => owner.username.clone(),
            Principal::AgentKey { key, .. } => key.name.clone(),
        }
    }

    pub fn agent_key_id(&self) -> Option<&str> {
        match &self.principal {
            Principal::OwnerSession { .. } => None,
            Principal::AgentKey { key, .. } => Some(key.id.as_str()),
        }
    }

    pub fn agent_name(&self) -> Option<&str> {
        match &self.principal {
            Principal::OwnerSession { .. } => None,
            Principal::AgentKey { key, .. } => Some(key.name.as_str()),
        }
    }

    pub fn image_owner_scope(&self) -> String {
        match &self.principal {
            Principal::OwnerSession { .. } => "owner".to_string(),
            Principal::AgentKey { key, .. } => format!("key:{}", key.id),
        }
    }

    pub fn effective_guardrails(&self) -> Option<AgentGuardrails> {
        match &self.principal {
            Principal::OwnerSession { .. } => None,
            Principal::AgentKey { key, .. } => Some(key.guardrails.clone()),
        }
    }

    pub fn guardrails(&self) -> AgentGuardrails {
        self.effective_guardrails()
            .unwrap_or_else(AgentGuardrails::owner_defaults)
    }

    pub fn allowed_nodes_for_view(&self) -> Vec<String> {
        match &self.principal {
            Principal::OwnerSession { .. } => Vec::new(),
            Principal::AgentKey { key, .. } => key.allowed_nodes.clone(),
        }
    }

    pub fn shared_apps(&self) -> Vec<String> {
        match &self.principal {
            Principal::OwnerSession { .. } => Vec::new(),
            Principal::AgentKey { key, .. } => key.shared_apps.clone(),
        }
    }

    pub fn is_node_allowed(&self, node_name: &str) -> bool {
        if node_name.eq_ignore_ascii_case(NO_ALLOWED_NODES_SENTINEL) {
            return false;
        }
        let matches_entry =
            |n: &String| !n.eq_ignore_ascii_case(NO_ALLOWED_NODES_SENTINEL) && n == node_name;
        match &self.principal {
            Principal::OwnerSession { .. } => true,
            Principal::AgentKey { key, .. } => {
                key.allowed_nodes.is_empty() || key.allowed_nodes.iter().any(matches_entry)
            }
        }
    }

    pub fn require_node_access(&self, node_name: &str) -> Result<(), (StatusCode, String)> {
        if self.is_node_allowed(node_name) {
            return Ok(());
        }
        let allowed = self.allowed_nodes_for_view();
        let label = match &self.principal {
            Principal::OwnerSession { .. } => "Owner".to_string(),
            Principal::AgentKey { key, .. } => format!("Agent key '{}'", key.name),
        };
        Err((
            StatusCode::FORBIDDEN,
            format!(
                "{label} is not permitted to access server '{node_name}' (allowed: {}).",
                allowed.join(", ")
            ),
        ))
    }

    pub fn access(&self) -> AccessLevel {
        match &self.principal {
            Principal::OwnerSession { .. } => AccessLevel::Full,
            Principal::AgentKey { key, .. } => key.access,
        }
    }

    pub fn require_owner(&self) -> Result<(), (StatusCode, String)> {
        if !self.is_owner() {
            return Err((StatusCode::FORBIDDEN, "Owner web session required.".into()));
        }
        Ok(())
    }

    pub fn require_access(&self, required: AccessLevel) -> Result<(), (StatusCode, String)> {
        if let Principal::AgentKey { ref key, .. } = self.principal {
            if required.allows_write() && !key.access.allows_write() {
                return Err((
                    StatusCode::FORBIDDEN,
                    format!(
                        "Agent key '{}' has read-only access and cannot perform write operations.",
                        key.name
                    ),
                ));
            }
        }
        Ok(())
    }

    /// Authorization invariant:
    /// - Owner session has unrestricted access to all apps.
    /// - Agent Key may create new apps when `key.guardrails.max_apps > 0`, and may access ONLY
    ///   apps it owns (`owner_key_id == Some(key.id)`) or explicitly listed in `key.shared_apps`.
    pub fn require_app_access(
        &self,
        app_name: &str,
        target: AppTarget<'_>,
    ) -> Result<(), (StatusCode, String)> {
        match &self.principal {
            Principal::OwnerSession { .. } => Ok(()),
            Principal::AgentKey { key, .. } => match target {
                AppTarget::New => {
                    if key.guardrails.max_apps == 0 {
                        return Err((
                            StatusCode::FORBIDDEN,
                            format!(
                                "Agent key '{}' cannot create new apps (max_apps = 0); it may only operate on explicitly shared apps.",
                                key.name
                            ),
                        ));
                    }
                    Ok(())
                }
                AppTarget::Existing { owner_key_id } => {
                    let owned = owner_key_id == Some(key.id.as_str());
                    let shared = key.shared_apps.iter().any(|a| a == app_name);
                    if !owned && !shared {
                        return Err((
                            StatusCode::FORBIDDEN,
                            format!(
                                "App '{app_name}' already exists and is not accessible to agent key '{}'. Choose another app name or add '{app_name}' to this key's shared apps.",
                                key.name
                            ),
                        ));
                    }
                    Ok(())
                }
            },
        }
    }
}

/// Extracts the real client IP while preventing spoofing across multiple `X-Forwarded-For`
/// headers and multi-hop trusted proxy chains.
pub fn extract_remote_ip(
    headers: &HeaderMap,
    peer: Option<SocketAddr>,
    trusted_proxies: &TrustedProxies,
) -> String {
    let trusted_proxy = match peer {
        Some(addr) if trusted_proxies.is_trusted(addr.ip()) => true,
        Some(addr) => return addr.ip().to_string(),
        #[cfg(test)]
        None => true,
        #[cfg(not(test))]
        None => false,
    };

    if trusted_proxy {
        let mut xff_ips: Vec<IpAddr> = Vec::new();
        for val in headers.get_all("x-forwarded-for") {
            if let Ok(s) = val.to_str() {
                for part in s.split(',') {
                    if let Ok(ip) = part.trim().parse::<IpAddr>() {
                        xff_ips.push(ip);
                    }
                }
            }
        }
        if !xff_ips.is_empty() {
            if let Some(&client_ip) = xff_ips
                .iter()
                .rev()
                .find(|&&ip| !trusted_proxies.is_trusted(ip))
            {
                return client_ip.to_string();
            }
            return xff_ips[0].to_string();
        }
        if let Some(ip) = headers
            .get_all("x-real-ip")
            .iter()
            .rev()
            .filter_map(|v| v.to_str().ok())
            .find_map(|s| s.trim().parse::<IpAddr>().ok())
        {
            return ip.to_string();
        }
    }

    peer.map(|addr| addr.ip().to_string())
        .unwrap_or_else(|| "127.0.0.1".to_string())
}

pub fn extract_cookies(headers: &HeaderMap, name: &str) -> Vec<String> {
    let mut out = Vec::new();
    for val in headers.get_all(header::COOKIE) {
        let Ok(raw) = val.to_str() else {
            continue;
        };
        for part in raw.split(';') {
            let trimmed = part.trim();
            if let Some((k, v)) = trimmed.split_once('=') {
                if k.trim() == name {
                    let token = v.trim();
                    if !token.is_empty() {
                        out.push(token.to_string());
                        if out.len() >= MAX_SESSION_COOKIES_TO_CHECK {
                            return out;
                        }
                    }
                }
            }
        }
    }
    out
}

pub fn verify_csrf_and_origin(
    headers: &HeaderMap,
    secure_cookies: bool,
) -> Result<(), (StatusCode, String)> {
    let csrf_headers: Vec<&axum::http::HeaderValue> =
        headers.get_all("x-berth-csrf").iter().collect();
    let csrf_ok = csrf_headers.len() == 1 && csrf_headers[0].to_str().ok() == Some("1");
    if !csrf_ok {
        return Err((StatusCode::FORBIDDEN, "Missing X-Berth-Csrf header.".into()));
    }

    let hosts: Vec<&axum::http::HeaderValue> = headers.get_all(header::HOST).iter().collect();
    if hosts.len() > 1 {
        return Err((
            StatusCode::FORBIDDEN,
            "Cross-origin request rejected.".into(),
        ));
    }
    let single_host = match hosts.first() {
        Some(h) => match h.to_str() {
            Ok(s) => Some(s.trim()),
            Err(_) => {
                return Err((
                    StatusCode::FORBIDDEN,
                    "Cross-origin request rejected.".into(),
                ));
            }
        },
        None => None,
    };

    let origins: Vec<&axum::http::HeaderValue> = headers.get_all(header::ORIGIN).iter().collect();
    if origins.len() > 1 {
        return Err((
            StatusCode::FORBIDDEN,
            "Cross-origin request rejected.".into(),
        ));
    }
    if let Some(raw_origin) = origins.first() {
        let Ok(origin) = raw_origin.to_str() else {
            return Err((
                StatusCode::FORBIDDEN,
                "Cross-origin request rejected.".into(),
            ));
        };
        let origin = origin.trim();
        let Some((scheme, rest)) = origin.split_once("://") else {
            return Err((
                StatusCode::FORBIDDEN,
                "Cross-origin request rejected.".into(),
            ));
        };
        if secure_cookies {
            if !scheme.eq_ignore_ascii_case("https") {
                return Err((StatusCode::FORBIDDEN, "Non-HTTPS Origin rejected.".into()));
            }
        } else if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
            return Err((
                StatusCode::FORBIDDEN,
                "Cross-origin request rejected.".into(),
            ));
        }
        if rest.is_empty()
            || rest.contains(['/', '?', '#', '@'])
            || rest.chars().any(char::is_whitespace)
        {
            return Err((
                StatusCode::FORBIDDEN,
                "Cross-origin request rejected.".into(),
            ));
        }
        let matches = match single_host {
            Some(rh) if !rh.is_empty() => rest.eq_ignore_ascii_case(rh),
            _ => false,
        };
        if !matches {
            return Err((
                StatusCode::FORBIDDEN,
                "Cross-origin request rejected.".into(),
            ));
        }
    }
    Ok(())
}

/// An explicit Authorization header must be unambiguous. A malformed header
/// must not silently switch the principal to the browser's owner session.
pub fn bearer_token(headers: &HeaderMap) -> Result<Option<&str>, (StatusCode, String)> {
    let mut values = headers.get_all(header::AUTHORIZATION).iter();
    let Some(first) = values.next() else {
        return Ok(None);
    };
    let token = first
        .to_str()
        .ok()
        .and_then(|value| value.split_once(' '))
        .filter(|(scheme, _)| scheme.eq_ignore_ascii_case("bearer"))
        .map(|(_, token)| token.trim())
        .filter(|token| {
            !token.is_empty() && !token.contains(char::is_whitespace) && !token.contains(',')
        });
    match (token, values.next()) {
        (Some(token), None) => Ok(Some(token)),
        _ => Err((
            StatusCode::UNAUTHORIZED,
            "Invalid Authorization header.".into(),
        )),
    }
}

pub fn authenticate(
    store: &Store,
    trusted_proxies: &TrustedProxies,
    secure_cookies: bool,
    method: &Method,
    headers: &HeaderMap,
    peer: Option<SocketAddr>,
) -> Result<AuthContext, (StatusCode, String)> {
    let remote_ip = extract_remote_ip(headers, peer, trusted_proxies);

    // 1. Bearer Agent Key authentication (CLI / AI agents / CI).
    if let Some(token_plain) = bearer_token(headers)? {
        let found = store
            .authenticate_agent_key(token_plain)
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
        let Some((key, owner_username)) = found else {
            return Err((
                StatusCode::UNAUTHORIZED,
                "Invalid, expired, or revoked agent key.".into(),
            ));
        };
        return Ok(AuthContext {
            principal: Principal::AgentKey {
                key,
                owner_username,
            },
            remote_ip,
        });
    }

    // 2. Owner Web Console session cookie authentication (requires CSRF header on mutating methods).
    let cookie_name = session_cookie_name(secure_cookies);
    let session_cookies = extract_cookies(headers, cookie_name);
    if !session_cookies.is_empty() {
        if !matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS) {
            verify_csrf_and_origin(headers, secure_cookies)?;
        }
        for session_plain in session_cookies {
            let owner_opt = store
                .authenticate_session(&session_plain)
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
            if let Some(owner) = owner_opt {
                return Ok(AuthContext {
                    principal: Principal::OwnerSession {
                        session_token: session_plain,
                        owner,
                    },
                    remote_ip,
                });
            }
        }
    }

    Err((StatusCode::UNAUTHORIZED, "Authentication required.".into()))
}

#[cfg(test)]
mod tests {
    #[test]
    fn explicit_credentials_cannot_fall_through_to_cookies() {
        let mut headers = HeaderMap::new();
        assert_eq!(bearer_token(&headers).unwrap(), None);
        headers.insert(header::AUTHORIZATION, "Basic invalid".parse().unwrap());
        assert!(bearer_token(&headers).is_err());
        headers.insert(header::AUTHORIZATION, "bearer abc".parse().unwrap());
        assert_eq!(bearer_token(&headers).unwrap(), Some("abc"));
        headers.append(header::AUTHORIZATION, "Bearer xyz".parse().unwrap());
        assert!(bearer_token(&headers).is_err());
    }

    use super::*;
    use axum::http::HeaderValue;

    #[test]
    fn extract_remote_ip_handles_duplicate_xff_headers_and_multi_hop_proxies() {
        let tp = TrustedProxies::parse_csv("10.0.0.0/8").unwrap();
        let loopback_peer: SocketAddr = "127.0.0.1:41234".parse().unwrap();
        let mut headers = HeaderMap::new();
        headers.append("x-forwarded-for", HeaderValue::from_static("1.1.1.1"));
        headers.append(
            "x-forwarded-for",
            HeaderValue::from_static("198.51.100.7, 10.2.0.5"),
        );
        assert_eq!(
            extract_remote_ip(&headers, Some(loopback_peer), &tp),
            "198.51.100.7"
        );

        let untrusted_peer: SocketAddr = "203.0.113.99:55123".parse().unwrap();
        let mut untrusted = HeaderMap::new();
        untrusted.insert("x-forwarded-for", HeaderValue::from_static("198.51.100.7"));
        // Even a spoofed synthetic header cannot override the TCP peer extension.
        untrusted.insert("x-berth-peer", HeaderValue::from_static("127.0.0.1"));
        assert_eq!(
            extract_remote_ip(&untrusted, Some(untrusted_peer), &tp),
            "203.0.113.99"
        );
    }

    #[test]
    fn verify_csrf_and_origin_enforces_https_scheme_when_secure() {
        let mut headers = HeaderMap::new();
        headers.insert("x-berth-csrf", HeaderValue::from_static("1"));
        headers.insert(
            header::HOST,
            HeaderValue::from_static("console.example.com"),
        );
        headers.insert(
            header::ORIGIN,
            HeaderValue::from_static("http://console.example.com"),
        );
        assert!(verify_csrf_and_origin(&headers, true).is_err());
        assert!(verify_csrf_and_origin(&headers, false).is_ok());

        headers.insert(
            header::ORIGIN,
            HeaderValue::from_static("https://console.example.com"),
        );
        assert!(verify_csrf_and_origin(&headers, true).is_ok());

        let mut non_utf8_origin = HeaderMap::new();
        non_utf8_origin.insert("x-berth-csrf", HeaderValue::from_static("1"));
        non_utf8_origin.insert(
            header::HOST,
            HeaderValue::from_static("console.example.com"),
        );
        non_utf8_origin.insert(
            header::ORIGIN,
            HeaderValue::from_bytes(&[0xff, 0xfe]).unwrap(),
        );
        assert_eq!(
            verify_csrf_and_origin(&non_utf8_origin, true)
                .unwrap_err()
                .0,
            StatusCode::FORBIDDEN
        );

        let mut dup_origin = HeaderMap::new();
        dup_origin.insert("x-berth-csrf", HeaderValue::from_static("1"));
        dup_origin.insert(
            header::HOST,
            HeaderValue::from_static("console.example.com"),
        );
        dup_origin.append(
            header::ORIGIN,
            HeaderValue::from_static("https://console.example.com"),
        );
        dup_origin.append(
            header::ORIGIN,
            HeaderValue::from_static("https://evil.example.com"),
        );
        assert_eq!(
            verify_csrf_and_origin(&dup_origin, true).unwrap_err().0,
            StatusCode::FORBIDDEN
        );

        let mut dup_host = HeaderMap::new();
        dup_host.insert("x-berth-csrf", HeaderValue::from_static("1"));
        dup_host.append(
            header::HOST,
            HeaderValue::from_static("console.example.com"),
        );
        dup_host.append(header::HOST, HeaderValue::from_static("evil.example.com"));
        assert_eq!(
            verify_csrf_and_origin(&dup_host, true).unwrap_err().0,
            StatusCode::FORBIDDEN
        );
        dup_host.insert(
            header::ORIGIN,
            HeaderValue::from_static("https://console.example.com"),
        );
        assert_eq!(
            verify_csrf_and_origin(&dup_host, true).unwrap_err().0,
            StatusCode::FORBIDDEN
        );
    }

    #[test]
    fn is_node_allowed_rejects_reserved_none_sentinel_defense_in_depth() {
        let owner_ctx = AuthContext {
            principal: Principal::OwnerSession {
                session_token: "tok".into(),
                owner: OwnerRecord {
                    id: "owner-1".into(),
                    username: "admin".into(),
                },
            },
            remote_ip: String::new(),
        };
        assert!(!owner_ctx.is_node_allowed("(none)"));
        assert!(!owner_ctx.is_node_allowed("(NONE)"));
        assert!(owner_ctx.is_node_allowed("srv-1"));

        let agent_ctx = AuthContext {
            principal: Principal::AgentKey {
                key: AgentKeyRecord {
                    id: "k1".into(),
                    name: "k1".into(),
                    token_hash: String::new(),
                    access: AccessLevel::Full,
                    shared_apps: Vec::new(),
                    allowed_nodes: vec![NO_ALLOWED_NODES_SENTINEL.to_string()],
                    guardrails: AgentGuardrails::default(),
                    expires_at: None,
                    revoked: false,
                },
                owner_username: "admin".into(),
            },
            remote_ip: String::new(),
        };
        assert!(!agent_ctx.is_node_allowed("(none)"));
        assert!(!agent_ctx.is_node_allowed("(NONE)"));
        assert!(!agent_ctx.is_node_allowed("srv-1"));
    }
}
