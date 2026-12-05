use crate::db::{AgentKeyRecord, Store, UserRecord};
use axum::http::{header, HeaderMap, Method, StatusCode};
use berth_common::{
    clamp_guardrails, AccessLevel, AgentGuardrails, TrustedProxies, UserRole,
    NO_ALLOWED_NODES_SENTINEL,
};
use std::net::IpAddr;

const SESSION_COOKIE_HTTP: &str = "berth_session";
const SESSION_COOKIE_HTTPS: &str = "__Host-berth_session";
const MAX_SESSION_COOKIES_TO_CHECK: usize = 8;

/// Returns `__Host-berth_session` under HTTPS (eliminating sibling-subdomain cookie tossing)
/// and `berth_session` only under plain-HTTP local development.
pub fn session_cookie_name(secure_cookies: bool) -> &'static str {
    if secure_cookies {
        SESSION_COOKIE_HTTPS
    } else {
        SESSION_COOKIE_HTTP
    }
}

/// Explicit access target eliminating ambiguity between creating a new app and
/// accessing an existing app owned by a user (and optionally a Harness Key).
#[derive(Debug, Clone, Copy)]
pub enum AppTarget<'a> {
    New,
    Existing {
        owner_user_id: &'a str,
        owner_key_id: Option<&'a str>,
    },
}

#[derive(Debug, Clone)]
pub enum Principal {
    AdminSession {
        session_token: String,
        user: UserRecord,
    },
    UserSession {
        session_token: String,
        user: UserRecord,
    },
    AgentKey {
        key: AgentKeyRecord,
        owner_user: UserRecord,
    },
}

#[derive(Debug, Clone)]
pub struct AuthContext {
    pub principal: Principal,
    pub remote_ip: String,
}

impl AuthContext {
    pub fn is_admin(&self) -> bool {
        matches!(self.principal, Principal::AdminSession { .. })
    }

    pub fn is_session(&self) -> bool {
        matches!(
            self.principal,
            Principal::AdminSession { .. } | Principal::UserSession { .. }
        )
    }

    pub fn owner_is_admin(&self) -> bool {
        match &self.principal {
            Principal::AdminSession { .. } => true,
            Principal::UserSession { .. } => false,
            Principal::AgentKey { owner_user, .. } => owner_user.role.is_admin(),
        }
    }

    pub fn user_id(&self) -> &str {
        match &self.principal {
            Principal::AdminSession { user, .. }
            | Principal::UserSession { user, .. }
            | Principal::AgentKey {
                owner_user: user, ..
            } => user.id.as_str(),
        }
    }

    pub fn username(&self) -> &str {
        match &self.principal {
            Principal::AdminSession { user, .. }
            | Principal::UserSession { user, .. }
            | Principal::AgentKey {
                owner_user: user, ..
            } => user.username.as_str(),
        }
    }

    pub fn role(&self) -> UserRole {
        match &self.principal {
            Principal::AdminSession { user, .. }
            | Principal::UserSession { user, .. }
            | Principal::AgentKey {
                owner_user: user, ..
            } => user.role,
        }
    }

    pub fn principal_type(&self) -> &'static str {
        match &self.principal {
            Principal::AdminSession { .. } => "admin",
            Principal::UserSession { .. } => "user",
            Principal::AgentKey { .. } => "agent",
        }
    }

    pub fn actor_label(&self) -> String {
        match &self.principal {
            Principal::AdminSession { user, .. } => user.username.clone(),
            Principal::UserSession { user, .. } => format!("user:{}", user.username),
            Principal::AgentKey { key, owner_user } => {
                if owner_user.role.is_admin() {
                    format!("agent:{}", key.name)
                } else {
                    format!("agent:{}/{}", owner_user.username, key.name)
                }
            }
        }
    }

    pub fn deployed_by_label(&self) -> String {
        match &self.principal {
            Principal::AdminSession { user, .. } | Principal::UserSession { user, .. } => {
                user.username.clone()
            }
            Principal::AgentKey { key, .. } => key.name.clone(),
        }
    }

    pub fn agent_key_id(&self) -> Option<&str> {
        match &self.principal {
            Principal::AdminSession { .. } | Principal::UserSession { .. } => None,
            Principal::AgentKey { key, .. } => Some(key.id.as_str()),
        }
    }

    pub fn agent_name(&self) -> Option<&str> {
        match &self.principal {
            Principal::AdminSession { .. } | Principal::UserSession { .. } => None,
            Principal::AgentKey { key, .. } => Some(key.name.as_str()),
        }
    }

    pub fn image_owner_scope(&self) -> String {
        match &self.principal {
            Principal::AdminSession { user, .. } | Principal::UserSession { user, .. } => {
                format!("user:{}", user.id)
            }
            Principal::AgentKey { key, .. } => format!("key:{}", key.id),
        }
    }

    pub fn effective_guardrails(&self) -> Option<AgentGuardrails> {
        match &self.principal {
            Principal::AdminSession { .. } => None,
            Principal::UserSession { user, .. } => Some(user.guardrails.clone()),
            Principal::AgentKey { key, owner_user } => {
                if owner_user.role.is_admin() {
                    Some(key.guardrails.clone())
                } else {
                    Some(clamp_guardrails(&key.guardrails, &owner_user.guardrails))
                }
            }
        }
    }

    pub fn guardrails(&self) -> AgentGuardrails {
        self.effective_guardrails()
            .unwrap_or_else(AgentGuardrails::owner_defaults)
    }

    pub fn user_ceiling_guardrails(&self) -> Option<&AgentGuardrails> {
        match &self.principal {
            Principal::AdminSession { .. } => None,
            Principal::UserSession { user, .. } => Some(&user.guardrails),
            Principal::AgentKey { owner_user, .. } => {
                if owner_user.role.is_admin() {
                    None
                } else {
                    Some(&owner_user.guardrails)
                }
            }
        }
    }

    pub fn allowed_nodes_for_view(&self) -> Vec<String> {
        match &self.principal {
            Principal::AdminSession { .. } => Vec::new(),
            Principal::UserSession { user, .. } => user.allowed_nodes.clone(),
            Principal::AgentKey { key, owner_user } => {
                if owner_user.role.is_admin() || owner_user.allowed_nodes.is_empty() {
                    key.allowed_nodes.clone()
                } else if key.allowed_nodes.is_empty() {
                    owner_user.allowed_nodes.clone()
                } else {
                    let inter: Vec<String> = key
                        .allowed_nodes
                        .iter()
                        .filter(|n| owner_user.allowed_nodes.iter().any(|u| u == *n))
                        .cloned()
                        .collect();
                    if inter.is_empty() {
                        // Never collapse a disjoint intersection to `[]` (which means "all servers").
                        vec![NO_ALLOWED_NODES_SENTINEL.to_string()]
                    } else {
                        inter
                    }
                }
            }
        }
    }

    pub fn shared_apps(&self) -> Vec<String> {
        match &self.principal {
            Principal::AdminSession { .. } | Principal::UserSession { .. } => Vec::new(),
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
            Principal::AdminSession { .. } => true,
            Principal::UserSession { user, .. } => {
                user.allowed_nodes.is_empty() || user.allowed_nodes.iter().any(matches_entry)
            }
            Principal::AgentKey { key, owner_user } => {
                let user_ok = owner_user.role.is_admin()
                    || owner_user.allowed_nodes.is_empty()
                    || owner_user.allowed_nodes.iter().any(matches_entry);
                let key_ok =
                    key.allowed_nodes.is_empty() || key.allowed_nodes.iter().any(matches_entry);
                user_ok && key_ok
            }
        }
    }

    pub fn require_node_access(&self, node_name: &str) -> Result<(), (StatusCode, String)> {
        if self.is_node_allowed(node_name) {
            return Ok(());
        }
        let allowed = self.allowed_nodes_for_view();
        let label = match &self.principal {
            Principal::AdminSession { .. } => "Admin".to_string(),
            Principal::UserSession { user, .. } => format!("User '{}'", user.username),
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
            Principal::AdminSession { .. } | Principal::UserSession { .. } => AccessLevel::Full,
            Principal::AgentKey { key, .. } => key.access,
        }
    }

    pub fn require_admin(&self) -> Result<(), (StatusCode, String)> {
        if !self.is_admin() {
            return Err((StatusCode::FORBIDDEN, "Admin session required.".into()));
        }
        Ok(())
    }

    pub fn require_session(&self) -> Result<(), (StatusCode, String)> {
        if !self.is_session() {
            return Err((StatusCode::FORBIDDEN, "Web session required.".into()));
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

    /// Strict authorization invariant:
    /// - Admin session has full access to all apps across all users.
    /// - User session may create new apps when `user.guardrails.max_apps > 0`, and may access
    ///   ONLY apps where `owner_user_id == user.id`.
    /// - Harness Key may create new apps when effective `max_apps > 0`, and may access ONLY apps
    ///   it owns (`owner_key_id == Some(key.id)`) or explicitly listed in `key.shared_apps`
    ///   (and for non-Admin key owners, strictly within `owner_user_id == owner_user.id`).
    pub fn require_app_access(
        &self,
        app_name: &str,
        target: AppTarget<'_>,
    ) -> Result<(), (StatusCode, String)> {
        match &self.principal {
            Principal::AdminSession { .. } => Ok(()),
            Principal::UserSession { user, .. } => match target {
                AppTarget::New => {
                    if user.guardrails.max_apps == 0 {
                        return Err((
                            StatusCode::FORBIDDEN,
                            format!(
                                "User '{}' cannot create new apps (max_apps = 0).",
                                user.username
                            ),
                        ));
                    }
                    Ok(())
                }
                AppTarget::Existing { owner_user_id, .. } => {
                    if owner_user_id != user.id {
                        return Err((
                            StatusCode::FORBIDDEN,
                            format!(
                                "User '{}' is not permitted to access app '{app_name}'.",
                                user.username
                            ),
                        ));
                    }
                    Ok(())
                }
            },
            Principal::AgentKey { key, owner_user } => match target {
                AppTarget::New => {
                    let eff = self.guardrails();
                    if eff.max_apps == 0 {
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
                AppTarget::Existing {
                    owner_user_id,
                    owner_key_id,
                } => {
                    if !owner_user.role.is_admin() && owner_user_id != owner_user.id {
                        return Err((
                            StatusCode::FORBIDDEN,
                            format!(
                                "Agent key '{}' is not permitted to access app '{app_name}'.",
                                key.name
                            ),
                        ));
                    }
                    let owned = owner_key_id == Some(key.id.as_str());
                    let shared = key.shared_apps.iter().any(|a| a == app_name);
                    if !owned && !shared {
                        return Err((
                            StatusCode::FORBIDDEN,
                            format!(
                                "Agent key '{}' is not permitted to access app '{app_name}'. Add '{app_name}' to this key's shared apps to grant access.",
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
pub fn extract_remote_ip(headers: &HeaderMap, trusted_proxies: &TrustedProxies) -> String {
    let peer = headers
        .get("x-berth-peer")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|v| !v.is_empty());

    let trusted_proxy = match peer {
        Some(peer_str) => match peer_str.parse::<IpAddr>() {
            Ok(ip) if trusted_proxies.is_trusted(ip) => true,
            Ok(ip) => {
                // Direct untrusted peer cannot spoof its own audit or rate-limit IP.
                return ip.to_string();
            }
            Err(_) => return "127.0.0.1".to_string(),
        },
        // In-process oneshot tests have no TCP ConnectInfo; fail closed in production builds.
        #[cfg(test)]
        None => true,
        #[cfg(not(test))]
        None => false,
    };

    if trusted_proxy {
        // Collect all valid IP entries across all X-Forwarded-For header lines in order,
        // then walk right-to-left skipping trusted proxy hops so a forged leading header
        // cannot bypass rate limits or spoof audit IPs.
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

    peer.unwrap_or("127.0.0.1").to_string()
}

/// Extracts up to `MAX_SESSION_COOKIES_TO_CHECK` cookie values matching `name` in order.
/// Checking multiple matching cookies defends against sibling-subdomain cookie tossing
/// while capping DB lookups against cookie-flood DoS.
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

pub fn authenticate(
    store: &Store,
    trusted_proxies: &TrustedProxies,
    secure_cookies: bool,
    method: &Method,
    headers: &HeaderMap,
) -> Result<AuthContext, (StatusCode, String)> {
    let remote_ip = extract_remote_ip(headers, trusted_proxies);

    // 1. Bearer Agent Key authentication (CLI / MCP / AI harness / CI).
    if let Some(auth_val) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    {
        if let Some(token_plain) = auth_val.strip_prefix("Bearer ").map(str::trim) {
            if token_plain.is_empty() {
                return Err((StatusCode::UNAUTHORIZED, "Empty bearer token.".into()));
            }
            let found = store
                .authenticate_agent_key(token_plain)
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
            let Some((key, owner_user)) = found else {
                return Err((
                    StatusCode::UNAUTHORIZED,
                    "Invalid, expired, or revoked agent key.".into(),
                ));
            };
            return Ok(AuthContext {
                principal: Principal::AgentKey { key, owner_user },
                remote_ip,
            });
        }
    }

    // 2. Web Console session cookie authentication (Admin or User; requires CSRF header on mutating methods).
    let cookie_name = session_cookie_name(secure_cookies);
    let session_cookies = extract_cookies(headers, cookie_name);
    if !session_cookies.is_empty() {
        if !matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS) {
            verify_csrf_and_origin(headers, secure_cookies)?;
        }
        for session_plain in session_cookies {
            let user_opt = store
                .authenticate_session(&session_plain)
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
            if let Some(user) = user_opt {
                let principal = if user.role.is_admin() {
                    Principal::AdminSession {
                        session_token: session_plain,
                        user,
                    }
                } else {
                    Principal::UserSession {
                        session_token: session_plain,
                        user,
                    }
                };
                return Ok(AuthContext {
                    principal,
                    remote_ip,
                });
            }
        }
    }

    Err((StatusCode::UNAUTHORIZED, "Authentication required.".into()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    #[test]
    fn extract_remote_ip_handles_duplicate_xff_headers_and_multi_hop_proxies() {
        let tp = TrustedProxies::parse_csv("10.0.0.0/8").unwrap();

        // Attacker injects a forged first X-Forwarded-For header; trusted edge proxy appends a second line.
        let mut headers = HeaderMap::new();
        headers.insert("x-berth-peer", HeaderValue::from_static("127.0.0.1"));
        headers.append("x-forwarded-for", HeaderValue::from_static("1.1.1.1"));
        headers.append(
            "x-forwarded-for",
            HeaderValue::from_static("198.51.100.7, 10.2.0.5"),
        );
        assert_eq!(extract_remote_ip(&headers, &tp), "198.51.100.7");

        // Direct untrusted peer cannot spoof X-Forwarded-For.
        let mut untrusted = HeaderMap::new();
        untrusted.insert("x-berth-peer", HeaderValue::from_static("203.0.113.99"));
        untrusted.insert("x-forwarded-for", HeaderValue::from_static("198.51.100.7"));
        assert_eq!(extract_remote_ip(&untrusted, &tp), "203.0.113.99");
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

        // Non-UTF-8 Origin must fail closed with 403 (never silently skip Origin validation).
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

        // Duplicate Origin headers must fail closed with 403 even if the first matches Host.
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

        // Duplicate Host headers must fail closed with 403 (with or without Origin).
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
        let pruned_user = UserRecord {
            id: "u1".into(),
            username: "alice".into(),
            role: UserRole::User,
            guardrails: AgentGuardrails::default(),
            allowed_nodes: vec![NO_ALLOWED_NODES_SENTINEL.to_string()],
            disabled: false,
            created_at: String::new(),
            last_login_at: None,
        };
        let user_ctx = AuthContext {
            principal: Principal::UserSession {
                session_token: "tok".into(),
                user: pruned_user.clone(),
            },
            remote_ip: String::new(),
        };
        assert!(!user_ctx.is_node_allowed("(none)"));
        assert!(!user_ctx.is_node_allowed("(NONE)"));
        assert!(!user_ctx.is_node_allowed("srv-1"));

        let admin_ctx = AuthContext {
            principal: Principal::AdminSession {
                session_token: "tok".into(),
                user: UserRecord {
                    role: UserRole::Admin,
                    allowed_nodes: Vec::new(),
                    ..pruned_user.clone()
                },
            },
            remote_ip: String::new(),
        };
        assert!(!admin_ctx.is_node_allowed("(none)"));
        assert!(!admin_ctx.is_node_allowed("(NONE)"));
        assert!(admin_ctx.is_node_allowed("srv-1"));

        let agent_ctx = AuthContext {
            principal: Principal::AgentKey {
                key: AgentKeyRecord {
                    id: "k1".into(),
                    owner_user_id: "u1".into(),
                    name: "k1".into(),
                    token_hash: String::new(),
                    access: AccessLevel::Full,
                    shared_apps: Vec::new(),
                    allowed_nodes: vec![NO_ALLOWED_NODES_SENTINEL.to_string()],
                    guardrails: AgentGuardrails::default(),
                    expires_at: None,
                    revoked: false,
                },
                owner_user: pruned_user,
            },
            remote_ip: String::new(),
        };
        assert!(!agent_ctx.is_node_allowed("(none)"));
        assert!(!agent_ctx.is_node_allowed("(NONE)"));
    }
}
