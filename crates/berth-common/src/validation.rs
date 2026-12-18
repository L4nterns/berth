use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv6Addr};
use thiserror::Error;

pub const DEFAULT_ALLOWED_IMAGES: &[&str] = &[
    "docker.io",
    "ghcr.io",
    "quay.io",
    "gcr.io",
    "mcr.microsoft.com",
    "public.ecr.aws",
];

pub const DEFAULT_ALLOWED_IMAGES_CSV: &str =
    "docker.io,ghcr.io,quay.io,gcr.io,mcr.microsoft.com,public.ecr.aws";

pub const BERTH_IMAGE_PREFIX: &str = "berth://";

pub const RESERVED_APP_NAMES: &[&str] = &[
    "admin", "api", "auth", "berth", "console", "control", "default", "gateway", "health",
    "internal", "metrics", "node", "nodes", "panel", "root", "system", "www",
];

pub const RESERVED_ENV_KEYS: &[&str] = &["PORT", "BERTH_APP", "BERTH_RELEASE"];

pub const MAX_ROUTES_PER_APP: usize = 1;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ValidationError {
    #[error("{0}")]
    Invalid(String),
}

pub type ValidationResult<T> = Result<T, ValidationError>;

fn err(msg: impl Into<String>) -> ValidationError {
    ValidationError::Invalid(msg.into())
}

/// Each Hub credential contains 32 random bytes encoded as unpadded URL-safe Base64.
#[derive(Clone, Copy)]
pub enum TokenKind {
    Session,
    Harness,
    Join,
    Node,
}

impl TokenKind {
    pub fn prefix(self) -> &'static str {
        match self {
            Self::Session => "bs_",
            Self::Harness => "bt_",
            Self::Join => "bn_",
            Self::Node => "bns_",
        }
    }

    pub fn validate(self, token: &str) -> ValidationResult<()> {
        if token.strip_prefix(self.prefix()).is_some_and(|s| {
            s.len() == 43
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
        }) {
            Ok(())
        } else {
            Err(err("Invalid credential type or format."))
        }
    }
}

pub fn validate_app_name(name: &str) -> ValidationResult<String> {
    let s = name.trim();
    if s.is_empty() || s.len() > 40 {
        return Err(err("App name must be 1-40 characters long."));
    }
    let bytes = s.as_bytes();
    if !bytes[0].is_ascii_lowercase() && !bytes[0].is_ascii_digit() {
        return Err(err("App name must start with a lowercase letter or digit."));
    }
    if !bytes[bytes.len() - 1].is_ascii_lowercase() && !bytes[bytes.len() - 1].is_ascii_digit() {
        return Err(err("App name must end with a lowercase letter or digit."));
    }
    if !s
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return Err(err(
            "App name may only contain lowercase letters, digits, and hyphens.",
        ));
    }
    if RESERVED_APP_NAMES.contains(&s) {
        return Err(err(format!("App name '{s}' is reserved.")));
    }
    Ok(s.to_string())
}

pub const MAX_PASSWORD_CHARS: usize = 128;

pub fn validate_password(password: &str) -> ValidationResult<()> {
    let len = password.chars().count();
    if len < 10 {
        return Err(err("Password must be at least 10 characters long."));
    }
    if len > MAX_PASSWORD_CHARS {
        return Err(err("Password must be at most 128 characters long."));
    }
    Ok(())
}

/// Validates a Berth account username (`2..=32` chars, lowercase ASCII `[a-z0-9][a-z0-9._-]{1,31}`, no `..`).
pub fn validate_username(username: &str) -> ValidationResult<String> {
    let s = username.trim();
    if s.len() < 2 || s.len() > 32 {
        return Err(err("Username must be 2-32 characters long."));
    }
    let bytes = s.as_bytes();
    if !bytes[0].is_ascii_lowercase() && !bytes[0].is_ascii_digit() {
        return Err(err("Username must start with a lowercase letter or digit."));
    }
    if s.contains("..") {
        return Err(err("Username cannot contain '..'."));
    }
    if !s
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(err(
            "Username may only contain lowercase letters, digits, '.', '_', and '-'.",
        ));
    }
    Ok(s.to_string())
}

/// Reserved fail-closed allowlist sentinel stored when a previously restricted server
/// allowlist has its last server deleted (never collapsed to `[]`, which means all servers).
pub const NO_ALLOWED_NODES_SENTINEL: &str = "(none)";

pub fn validate_node_name(name: &str) -> ValidationResult<String> {
    let s = name.trim();
    if s.is_empty() || s.chars().count() > 40 {
        return Err(err("Server name must be 1-40 characters."));
    }
    if s.chars().any(|c| c.is_control()) {
        return Err(err("Server name can't contain control characters."));
    }
    if s.eq_ignore_ascii_case(NO_ALLOWED_NODES_SENTINEL) {
        return Err(err("Server name '(none)' is reserved."));
    }
    Ok(s.to_string())
}

fn is_valid_dns_label(label: &str) -> bool {
    if label.is_empty() || label.len() > 63 {
        return false;
    }
    let b = label.as_bytes();
    if !b[0].is_ascii_alphanumeric() || !b[b.len() - 1].is_ascii_alphanumeric() {
        return false;
    }
    label
        .bytes()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
}

fn is_whatwg_numeric_label(label: &str) -> bool {
    !label.is_empty()
        && (label.bytes().all(|b| b.is_ascii_digit())
            || label
                .strip_prefix("0x")
                .or_else(|| label.strip_prefix("0X"))
                .is_some_and(|hex| hex.bytes().all(|b| b.is_ascii_hexdigit())))
}

pub fn validate_hostname(host: &str) -> ValidationResult<String> {
    let normalized = host
        .trim()
        .to_ascii_lowercase()
        .trim_end_matches('.')
        .to_string();
    if normalized.is_empty() || normalized.len() > 253 || !normalized.contains('.') {
        return Err(err(format!("Invalid hostname: '{host}'")));
    }
    for label in normalized.split('.') {
        if !is_valid_dns_label(label) {
            return Err(err(format!("Invalid hostname label in '{host}'")));
        }
    }
    if normalized
        .rsplit('.')
        .next()
        .is_some_and(is_whatwg_numeric_label)
    {
        return Err(err(format!("Hostname TLD cannot be numeric in '{host}'")));
    }
    Ok(normalized)
}

/// Parsed flexible app domain pattern of the form `<prefix>{app}<suffix>.<parent_domain>`.
/// Examples:
/// - `{app}.apps.example.com` (or shorthand `apps.example.com`) -> `demo.apps.example.com`
/// - `app-{app}.example.com` -> `app-demo.example.com` (single-level `*.example.com`)
/// - `{app}-app.example.com` -> `demo-app.example.com` (single-level `*.example.com`)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DomainPatternParts {
    pub prefix: String,
    pub suffix: String,
    pub parent_domain: String,
}

impl DomainPatternParts {
    pub fn canonical(&self) -> String {
        format!(
            "{}{{app}}{}.{}",
            self.prefix, self.suffix, self.parent_domain
        )
    }

    pub fn wildcard_domain(&self) -> String {
        format!("*.{}", self.parent_domain)
    }

    pub fn format_domain(&self, app_name: &str) -> String {
        format!(
            "{}{app_name}{}.{}",
            self.prefix, self.suffix, self.parent_domain
        )
    }
}

/// Validates a parent domain (`localhost` or multi-label DNS hostname).
fn validate_base_domain(raw: &str) -> ValidationResult<String> {
    let clean = raw
        .trim()
        .to_ascii_lowercase()
        .trim_start_matches("https://")
        .trim_start_matches("http://")
        .trim_end_matches('/')
        .trim_matches('.')
        .to_string();
    let clean = if clean == "localhost" {
        "localhost".to_string()
    } else {
        validate_hostname(&clean)?
    };
    let sample = format!("{}.{clean}", "a".repeat(40));
    validate_hostname(&sample)?;
    Ok(clean)
}

/// Parses and validates a flexible wildcard domain template.
/// Accepts:
/// - Shorthand bare domain: `apps.example.com` -> normalized to `{app}.apps.example.com`
/// - Explicit placeholder anywhere inside the leftmost DNS label:
///   `{app}.apps.example.com`, `app-{app}.example.com`, `{app}-app.example.com`, `berth-{app}-svc.example.com`.
pub fn parse_domain_pattern(raw: &str) -> ValidationResult<DomainPatternParts> {
    let clean = raw
        .trim()
        .to_ascii_lowercase()
        .trim_start_matches("https://")
        .trim_start_matches("http://")
        .trim_end_matches('/')
        .trim_matches('.')
        .to_string();
    if clean.is_empty() {
        return Err(err(
            "Domain template is required (e.g. '{app}.apps.example.com' or 'app-{app}.example.com').",
        ));
    }
    if clean.contains('*') {
        return Err(err(
            "Use '{app}' instead of '*' (e.g. '{app}.apps.example.com' or 'app-{app}.example.com').",
        ));
    }
    if clean.bytes().any(|b| b.is_ascii_whitespace() || b == b'/') {
        return Err(err("Domain template cannot contain spaces or paths."));
    }

    if !clean.contains("{app}") {
        if clean.contains('{') || clean.contains('}') {
            return Err(err(
                "Only the '{app}' placeholder is supported in domain templates.",
            ));
        }
        let parent_domain = validate_base_domain(&clean)?;
        return Ok(DomainPatternParts {
            prefix: String::new(),
            suffix: String::new(),
            parent_domain,
        });
    }

    let Some((first_label, raw_parent)) = clean.split_once('.') else {
        return Err(err(
            "Domain template must include a parent domain after '.' (e.g. '{app}.apps.example.com' or 'app-{app}.example.com').",
        ));
    };
    if raw_parent.contains("{app}") || raw_parent.contains('{') || raw_parent.contains('}') {
        return Err(err(
            "'{app}' must appear once inside the leftmost DNS label (e.g. '{app}.apps.example.com', 'app-{app}.example.com', or '{app}-app.example.com').",
        ));
    }

    let Some((prefix, suffix)) = first_label.split_once("{app}") else {
        return Err(err("'{app}' must appear inside the leftmost DNS label."));
    };
    if suffix.contains("{app}")
        || prefix.contains('{')
        || prefix.contains('}')
        || suffix.contains('{')
        || suffix.contains('}')
    {
        return Err(err(
            "'{app}' may appear at most once and no other braces are allowed.",
        ));
    }
    let valid_part = |part: &str| {
        part.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    };
    if !valid_part(prefix) || !valid_part(suffix) {
        return Err(err(
            "Prefix and suffix around '{app}' may only contain lowercase letters, digits, and hyphens.",
        ));
    }
    if !prefix.is_empty() && prefix.starts_with('-') {
        return Err(err("Domain template prefix cannot start with a hyphen."));
    }
    if !suffix.is_empty() && suffix.ends_with('-') {
        return Err(err("Domain template suffix cannot end with a hyphen."));
    }
    // App names can be up to 40 chars; DNS labels cap at 63 chars.
    if prefix.len() + suffix.len() > 23 {
        return Err(err(
            "Combined prefix and suffix around '{app}' must be at most 23 characters.",
        ));
    }

    let parent_domain = if raw_parent == "localhost" {
        "localhost".to_string()
    } else {
        validate_hostname(raw_parent)?
    };
    let sample = format!("{prefix}{}{suffix}.{parent_domain}", "a".repeat(40));
    validate_hostname(&sample)?;

    Ok(DomainPatternParts {
        prefix: prefix.to_string(),
        suffix: suffix.to_string(),
        parent_domain,
    })
}

/// Validates a required Hub public origin URL (`http(s)://<host>[:port]`).
/// Rejects paths, query strings, fragments, userinfo, and shell metacharacters because
/// the canonical origin is interpolated into CLI/install snippets.
pub fn validate_hub_public_url(raw: &str) -> ValidationResult<String> {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return Err(err(
            "Console public URL is required (e.g. 'https://console.example.com' or 'http://127.0.0.1:8081').",
        ));
    }
    if trimmed.len() > 264 {
        return Err(err("Console public URL must be at most 264 characters."));
    }
    if trimmed.chars().any(|c| {
        c.is_control()
            || c.is_whitespace()
            || matches!(
                c,
                '?' | '#' | '@' | '\'' | '"' | '`' | '$' | ';' | '|' | '&' | '\\'
            )
    }) {
        return Err(err(
            "Console public URL must be an origin like 'https://berth.example.com' without paths, queries, or special characters.",
        ));
    }
    let (scheme, authority) = if let Some(rest) = trimmed
        .get(..8)
        .filter(|s| s.eq_ignore_ascii_case("https://"))
        .map(|_| &trimmed[8..])
    {
        ("https", rest)
    } else if let Some(rest) = trimmed
        .get(..7)
        .filter(|s| s.eq_ignore_ascii_case("http://"))
        .map(|_| &trimmed[7..])
    {
        ("http", rest)
    } else {
        return Err(err(
            "Console public URL must start with 'https://' or 'http://'.",
        ));
    };
    if authority.is_empty() || authority.contains('/') {
        return Err(err(
            "Console public URL must be an origin only (e.g. 'https://berth.example.com', without a path).",
        ));
    }
    let (canonical_host, port_opt) = if let Some(after_bracket) = authority.strip_prefix('[') {
        let Some((v6_raw, rest)) = after_bracket.split_once(']') else {
            return Err(err("Invalid IPv6 host in console public URL."));
        };
        let v6: Ipv6Addr = v6_raw
            .parse()
            .map_err(|_| err("Invalid IPv6 address in console public URL."))?;
        let port = if rest.is_empty() {
            None
        } else if let Some(p_str) = rest.strip_prefix(':') {
            // Rust's integer parser accepts a leading '+'; require plain ASCII digits so the
            // hub URL grammar matches the console's client-side validator exactly.
            if p_str.is_empty() || !p_str.bytes().all(|b| b.is_ascii_digit()) {
                return Err(err("Invalid port in console public URL."));
            }
            let p: u16 = p_str
                .parse()
                .map_err(|_| err("Invalid port in console public URL."))?;
            Some(validate_port(p)?)
        } else {
            return Err(err("Invalid authority in console public URL."));
        };
        (format!("[{v6}]"), port)
    } else {
        let (host_raw, port) = match authority.rsplit_once(':') {
            Some((h, p_str)) if !h.contains(':') => {
                if p_str.is_empty() || !p_str.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(err("Invalid port in console public URL."));
                }
                let p: u16 = p_str
                    .parse()
                    .map_err(|_| err("Invalid port in console public URL."))?;
                (h, Some(validate_port(p)?))
            }
            Some(_) => return Err(err("Invalid host in console public URL.")),
            None => (authority, None),
        };
        let lower = host_raw.to_ascii_lowercase();
        let canonical = if lower == "localhost" {
            "localhost".to_string()
        } else if let Ok(ip) = lower.parse::<IpAddr>() {
            ip.to_string()
        } else {
            validate_hostname(&lower)?
        };
        (canonical, port)
    };
    let default_port = if scheme == "http" { 80 } else { 443 };
    Ok(match port_opt {
        Some(p) if p != default_port => format!("{scheme}://{canonical_host}:{p}"),
        _ => format!("{scheme}://{canonical_host}"),
    })
}

/// Validates and canonicalizes a flexible domain template (e.g. `apps.example.com` -> `{app}.apps.example.com`).
pub fn validate_domain_pattern(raw: &str) -> ValidationResult<String> {
    Ok(parse_domain_pattern(raw)?.canonical())
}

/// Parsed app URL template: the public scheme plus the canonical `{app}` domain template and
/// optional non-default port, all derived from a single input such as
/// `https://{app}.apps.example.com` or `http://app-{app}.example.com:8080`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppUrlTemplate {
    pub scheme: String,
    pub domain_pattern: String,
    pub port: u16,
}

/// Parses a single app URL template into `(scheme, domain_pattern, port)`.
///
/// Accepts an optional `http://`/`https://` prefix (default `https`) and an optional `:port`.
/// Explicit default ports (`:443` for https, `:80` for http) normalize to `0`.
/// Rejects paths, queries, fragments, userinfo, non-http(s) schemes, port `0`/out-of-range,
/// whitespace, and shell metacharacters.
pub fn parse_app_url_template(raw: &str) -> ValidationResult<AppUrlTemplate> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(err(
            "App URL template is required (e.g. 'https://{app}.apps.example.com').",
        ));
    }
    if raw.chars().any(|c| {
        c.is_control()
            || c.is_whitespace()
            || matches!(
                c,
                '?' | '#' | '@' | '\'' | '"' | '`' | '$' | ';' | '|' | '&' | '\\' | '<' | '>'
            )
    }) {
        return Err(err(
            "App URL template cannot contain spaces, paths, queries, userinfo, or special characters.",
        ));
    }

    let lower = trimmed.to_ascii_lowercase();
    let (scheme, rest) = if lower.starts_with("https://") {
        ("https", &trimmed[8..])
    } else if lower.starts_with("http://") {
        ("http", &trimmed[7..])
    } else if lower.contains("://") {
        return Err(err(
            "App URL template must start with 'https://' or 'http://'.",
        ));
    } else {
        ("https", trimmed)
    };

    let rest = rest.trim_end_matches('/');
    if rest.is_empty() {
        return Err(err(
            "App URL template must include a domain (e.g. 'https://{app}.apps.example.com').",
        ));
    }
    if rest.contains('/') {
        return Err(err(
            "App URL template must be an origin only (e.g. 'https://{app}.apps.example.com', without a path).",
        ));
    }

    let (host, port) = match rest.rsplit_once(':') {
        Some((host, port_str)) => {
            if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
                return Err(err("Invalid port in app URL template."));
            }
            let port: u16 = port_str
                .parse()
                .map_err(|_| err("Invalid port in app URL template."))?;
            let port = validate_port(port)?;
            let default_port = if scheme == "http" { 80 } else { 443 };
            (host, if port == default_port { 0 } else { port })
        }
        None => (rest, 0),
    };

    Ok(AppUrlTemplate {
        scheme: scheme.to_string(),
        domain_pattern: validate_domain_pattern(host)?,
        port,
    })
}

/// Formats a stored `(scheme, domain_pattern, port)` triple back into the canonical single-input
/// URL template shown in the console. Returns an empty string when no domain template is set.
pub fn format_app_url_template(scheme: &str, domain_pattern: &str, port: u16) -> String {
    let pattern = domain_pattern.trim();
    if pattern.is_empty() {
        return String::new();
    }
    let scheme = if scheme.eq_ignore_ascii_case("http") {
        "http"
    } else {
        "https"
    };
    let default_port = if scheme == "http" { 80 } else { 443 };
    if port == 0 || port == default_port {
        format!("{scheme}://{pattern}")
    } else {
        format!("{scheme}://{pattern}:{port}")
    }
}

/// Returns the DNS wildcard record (`*.<parent_domain>`) for a domain pattern, or empty string if unconfigured.
pub fn wildcard_domain_for_pattern(pattern: &str) -> String {
    if pattern.trim().is_empty() {
        return String::new();
    }
    parse_domain_pattern(pattern)
        .map(|p| p.wildcard_domain())
        .unwrap_or_default()
}

pub fn validate_port(port: u16) -> ValidationResult<u16> {
    if port == 0 {
        return Err(err("Port must be between 1 and 65535."));
    }
    Ok(port)
}

pub fn validate_health_path(path: &str) -> ValidationResult<String> {
    if path.is_empty() {
        return Ok("/".to_string());
    }
    if !path.starts_with('/') || path.len() > 256 {
        return Err(err(
            "Health path must start with '/' and be <= 256 characters.",
        ));
    }
    if path.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err(err(
            "Health path contains whitespace or control characters.",
        ));
    }
    Ok(path.to_string())
}

/// Detects non-canonical numeric/octal/hex IPv4 shorthands (e.g. `127.1`, `0x7f000001`, `2130706433`)
/// that `IpAddr::parse` rejects but OS resolvers may interpret as loopback/private IPv4 addresses.
pub fn is_ambiguous_numeric_host(host: &str) -> bool {
    let clean = host.trim_end_matches('.');
    if clean.is_empty() {
        return true;
    }
    let parts: Vec<&str> = clean.split('.').collect();
    parts.len() <= 4
        && parts.iter().all(|part| {
            !part.is_empty()
                && (part.bytes().all(|b| b.is_ascii_digit())
                    || part
                        .strip_prefix("0x")
                        .or_else(|| part.strip_prefix("0X"))
                        .is_some_and(|hex| {
                            !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit())
                        }))
        })
}

/// Parsed canonical OCI image identity used for syntax validation, policy enforcement, and pulling.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanonicalImageRef {
    pub raw: String,
    /// Canonical lowercased registry (`host` or `host:port`, with `[ipv6]` bracketed).
    pub registry: String,
    /// Canonical unbracketed registry hostname or IP literal (suitable for DNS lookup / IP parsing).
    pub registry_host: String,
    pub registry_port: Option<u16>,
    /// True for loopback, RFC1918, CGNAT/Tailscale, IPv6 ULA, `localhost`, `*.localhost`,
    /// `*.local`, `*.internal`, or single-label `host:port` registries.
    pub is_private_or_local: bool,
    /// Lowercased `<registry>/<repository>` without `:tag` or `@digest`.
    pub canonical_repo: String,
    /// Canonical pullable reference with explicit registry, lowercase repo, and explicit `:tag` or `@sha256:...`.
    pub canonical_ref: String,
}

/// Result of evaluating an OCI image reference against a node's `--allowed-images` policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImagePolicyMatch {
    pub parsed: CanonicalImageRef,
    /// True when matched by an explicit registry or `registry/org` rule; false when permitted
    /// solely via wildcard `*` (signaling `berth-node` to perform a pre-pull DNS SSRF check).
    pub matched_explicit_rule: bool,
}

/// Unconditionally blocked non-host and cloud-metadata IP ranges that can never be valid
/// OCI registries even if an operator lists them explicitly.
fn is_unconditionally_blocked_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, ..] = v4.octets();
            a == 0 // 0.0.0.0/8 ("this network", connects to loopback on Linux)
                || v4.is_link_local() // 169.254.0.0/16 (cloud IMDS + link-local)
                || v4.is_multicast() // 224.0.0.0/4
                || a >= 240 // 240.0.0.0/4 (Class E + broadcast)
        }
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_unconditionally_blocked_ip(IpAddr::V4(mapped));
            }
            let segs = v6.segments();
            let seg0 = segs[0];
            v6.is_unspecified() // ::
                || v6.is_multicast() // ff00::/8
                || (seg0 & 0xffc0) == 0xfe80 // fe80::/10 link-local
                || (seg0 == 0x0100 && segs[1] == 0 && segs[2] == 0 && segs[3] == 0) // 100::/64 discard
                || (segs[..6] == [0, 0, 0, 0, 0, 0] && !v6.is_loopback()) // ::/96 except ::1
                || segs[..6] == [0, 0, 0, 0, 0xffff, 0] // ::ffff:0:0:0/96 IPv4-translated
        }
    }
}

/// Parses and canonicalizes an OCI image reference (syntax + unconditional metadata/non-host rejection).
/// Syntactically valid private/local registries (`localhost`, `*.local`, `*.internal`, single-label
/// `host:port`, RFC1918, loopback, Tailscale/CGNAT, IPv6 ULA) are accepted here with
/// `is_private_or_local = true` so node policy (`check_image_allowed`) can decide trust.
pub fn parse_oci_image_ref(image: &str) -> ValidationResult<CanonicalImageRef> {
    let s = image.trim();
    if s.is_empty() || s.len() > 256 {
        return Err(err("Image reference must be 1-256 characters."));
    }
    if s.starts_with('-') || s.starts_with('/') || s.ends_with('/') || s.contains("//") {
        return Err(err(format!("Malformed OCI image reference: '{s}'")));
    }
    if !s.bytes().all(|b| {
        b.is_ascii_alphanumeric()
            || matches!(b, b'.' | b'_' | b'-' | b'/' | b':' | b'@' | b'[' | b']')
    }) {
        return Err(err(format!(
            "Invalid characters in OCI image reference: '{s}'"
        )));
    }
    if s.contains("..") {
        return Err(err("Image reference cannot contain '..'."));
    }

    // Split optional `@sha256:<64-lowercase-hex>` digest first.
    let (before_digest, digest_opt) = if let Some((head, dig)) = s.split_once('@') {
        if head.is_empty() || dig.contains('@') || dig.contains('/') {
            return Err(err(format!("Malformed OCI image digest in '{s}'")));
        }
        let hex = dig.strip_prefix("sha256:").ok_or_else(|| {
            err(format!(
                "OCI image digest must use sha256:<64 lowercase hex chars> in '{s}'"
            ))
        })?;
        if hex.len() != 64 || !hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
            return Err(err(format!(
                "OCI image digest must be sha256:<64 lowercase hex chars> in '{s}'"
            )));
        }
        (head, Some(dig))
    } else {
        (s, None)
    };

    // Match Docker Engine's `distribution/reference` domain split semantics: any first path segment
    // containing `.`, `:`, `localhost`, uppercase letters, or numeric IP shorthands is treated as
    // an explicit registry host so Berth and dockerd can never disagree on the target registry.
    let first = before_digest.split('/').next().unwrap_or("");
    let has_explicit_registry = before_digest.contains('/')
        && (first.contains('.')
            || first.contains(':')
            || first.eq_ignore_ascii_case("localhost")
            || first.bytes().any(|b| b.is_ascii_uppercase())
            || is_ambiguous_numeric_host(first));

    let (raw_registry, raw_repo_and_tag) = if has_explicit_registry {
        let rest = &before_digest[first.len() + 1..];
        if rest.is_empty() {
            return Err(err(format!("Missing repository path in image '{s}'")));
        }
        (first.to_ascii_lowercase(), rest)
    } else {
        ("docker.io".to_string(), before_digest)
    };

    let (host, is_bracketed, port_str_opt) =
        if let Some(after_bracket) = raw_registry.strip_prefix('[') {
            let Some((v6_part, rem)) = after_bracket.split_once(']') else {
                return Err(err("Malformed IPv6 registry host in image reference."));
            };
            let port_str = if rem.is_empty() {
                None
            } else if let Some(p) = rem.strip_prefix(':') {
                Some(p)
            } else {
                return Err(err("Malformed registry port in image reference."));
            };
            (v6_part, true, port_str)
        } else if let Some((h, p)) = raw_registry.split_once(':') {
            if p.contains(':') {
                return Err(err("Malformed registry port in image reference."));
            }
            (h, false, Some(p))
        } else {
            (raw_registry.as_str(), false, None)
        };

    let registry_port = match port_str_opt {
        Some(p_str) => {
            let p: u16 = p_str
                .parse()
                .map_err(|_| err("Invalid registry port in image reference."))?;
            if p == 0 {
                return Err(err("Invalid registry port in image reference."));
            }
            Some(p)
        }
        None => None,
    };

    let (registry_host, is_private_or_local) = if is_bracketed {
        let v6 = host
            .trim_end_matches('.')
            .parse::<Ipv6Addr>()
            .map_err(|_| err("Bracketed registry host must be a valid IPv6 literal."))?;
        let ip = IpAddr::V6(v6);
        if is_unconditionally_blocked_ip(ip) {
            return Err(err(
                "Image registry cannot point to link-local, metadata, multicast, or non-host IP ranges.",
            ));
        }
        (v6.to_string(), is_private_or_special_ip(ip))
    } else {
        let clean_host = host.trim_end_matches('.').to_ascii_lowercase();
        if clean_host.is_empty() {
            return Err(err("Image registry host cannot be empty."));
        }
        let clean_host = if registry_port.is_none()
            && (clean_host == "index.docker.io" || clean_host == "registry-1.docker.io")
        {
            "docker.io".to_string()
        } else {
            clean_host
        };
        if let Ok(ip) = clean_host.parse::<IpAddr>() {
            if is_unconditionally_blocked_ip(ip) {
                return Err(err(
                    "Image registry cannot point to link-local, metadata, multicast, or non-host IP ranges.",
                ));
            }
            (ip.to_string(), is_private_or_special_ip(ip))
        } else if is_ambiguous_numeric_host(&clean_host) {
            return Err(err(
                "Image registry cannot use ambiguous numeric host shorthand.",
            ));
        } else if clean_host == "localhost" {
            ("localhost".to_string(), true)
        } else if clean_host.contains('.') {
            let valid = validate_hostname(&clean_host).map_err(|_| {
                err(format!(
                    "Image registry host '{host}' must be a valid hostname or IP address."
                ))
            })?;
            let is_local_tld = valid.ends_with(".localhost")
                || valid.ends_with(".local")
                || valid.ends_with(".internal");
            (valid, is_local_tld)
        } else if registry_port.is_some() && is_valid_dns_label(&clean_host) {
            (clean_host, true)
        } else {
            return Err(err(format!(
                "Image registry host '{host}' must be a valid hostname, IP address, or host:port."
            )));
        }
    };

    let registry = if is_bracketed {
        match registry_port {
            Some(p) => format!("[{registry_host}]:{p}"),
            None => format!("[{registry_host}]"),
        }
    } else {
        match registry_port {
            Some(p) => format!("{registry_host}:{p}"),
            None => registry_host.clone(),
        }
    };

    let repo_and_tag = if registry == "docker.io" && !raw_repo_and_tag.contains('/') {
        format!("library/{raw_repo_and_tag}")
    } else {
        raw_repo_and_tag.to_string()
    };

    // Split optional `:tag` strictly from the repository portion.
    let (repo_only, tag_opt) = if let Some((repo, tag)) = repo_and_tag.split_once(':') {
        if tag.is_empty() || tag.len() > 128 || tag.contains(':') || tag.contains('/') {
            return Err(err(format!("Malformed OCI image tag in '{s}'")));
        }
        let tb = tag.as_bytes();
        if !(tb[0].is_ascii_alphanumeric() || tb[0] == b'_')
            || !tag
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        {
            return Err(err(format!("Invalid OCI image tag in '{s}'")));
        }
        (repo, Some(tag))
    } else {
        (repo_and_tag.as_str(), None)
    };

    if repo_only.is_empty() || repo_only.starts_with('/') || repo_only.ends_with('/') {
        return Err(err(format!("Malformed repository name in image '{s}'")));
    }
    for seg in repo_only.split('/') {
        let sb = seg.as_bytes();
        if sb.is_empty()
            || !(sb[0].is_ascii_lowercase() || sb[0].is_ascii_digit())
            || !(sb[sb.len() - 1].is_ascii_lowercase() || sb[sb.len() - 1].is_ascii_digit())
            || !seg.bytes().all(|b| {
                b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
            })
        {
            return Err(err(format!(
                "Invalid repository path segment '{seg}' in OCI image '{s}' (must be lowercase alphanumeric)."
            )));
        }
    }

    let canonical_repo = format!("{registry}/{repo_only}");
    let canonical_ref = if let Some(digest) = digest_opt {
        format!("{canonical_repo}@{digest}")
    } else {
        let tag = tag_opt.unwrap_or("latest");
        format!("{canonical_repo}:{tag}")
    };

    Ok(CanonicalImageRef {
        raw: s.to_string(),
        registry,
        registry_host,
        registry_port,
        is_private_or_local,
        canonical_repo,
        canonical_ref,
    })
}

/// Parsed canonical Berth local-push image reference (`berth://<name>@sha256:<64-hex>`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BerthImageRef {
    pub name: String,
    pub digest: String,
    pub canonical_ref: String,
}

/// Trust classification for a node's remote `--allowed-images` allowlist.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImagePolicyTrust {
    LocalOnly,
    CuratedTrusted,
    CustomOrWildcard,
}

/// Result of authorizing an image reference for deployment (either remote OCI pull or Hub-stored `berth://` push).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ImageRefKind {
    Remote(ImagePolicyMatch),
    BerthLocal(BerthImageRef),
}

/// Strictly validates a canonical lowercase SHA-256 digest (`^sha256:[0-9a-f]{64}$`).
pub fn validate_sha256_digest(digest: &str) -> ValidationResult<&str> {
    let Some(hex) = digest.strip_prefix("sha256:") else {
        return Err(err(format!(
            "Invalid SHA-256 digest '{digest}': expected 'sha256:<64 lowercase hex chars>'."
        )));
    };
    if hex.len() != 64 || !hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(err(format!(
            "Invalid SHA-256 digest '{digest}': expected 'sha256:<64 lowercase hex chars>'."
        )));
    }
    Ok(digest)
}

/// Validates a Berth local-push image display name (`1..=63` chars, starts with `[a-z0-9]`,
/// allowed `[a-z0-9._-]`, no `..`, no `/`).
pub fn validate_berth_image_name(name: &str) -> ValidationResult<String> {
    let s = name.trim();
    if s.is_empty() || s.len() > 63 {
        return Err(err("Image name must be 1-63 characters long."));
    }
    let bytes = s.as_bytes();
    if !bytes[0].is_ascii_lowercase() && !bytes[0].is_ascii_digit() {
        return Err(err(
            "Image name must start with a lowercase letter or digit.",
        ));
    }
    if s.contains("..") {
        return Err(err("Image name cannot contain '..'."));
    }
    if !s
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(err(
            "Image name may only contain lowercase letters, digits, '.', '_', and '-'.",
        ));
    }
    Ok(s.to_string())
}

pub fn is_berth_image_ref(input: &str) -> bool {
    input.trim().starts_with(BERTH_IMAGE_PREFIX)
}

/// Parses and validates a canonical Berth local-push image reference (`berth://<name>@sha256:<64-hex>`).
pub fn parse_berth_image_ref(input: &str) -> ValidationResult<BerthImageRef> {
    let trimmed = input.trim();
    let Some(rest) = trimmed.strip_prefix(BERTH_IMAGE_PREFIX) else {
        return Err(err(format!(
            "Invalid Berth image reference '{input}': must start with '{BERTH_IMAGE_PREFIX}'."
        )));
    };
    let Some((raw_name, raw_digest)) = rest.split_once('@') else {
        return Err(err(format!(
            "Invalid Berth image reference '{input}': expected 'berth://<name>@sha256:<64-hex>'."
        )));
    };
    if raw_name != raw_name.trim() {
        return Err(err(format!(
            "Invalid Berth image reference '{input}': unexpected whitespace in image name."
        )));
    }
    let name = validate_berth_image_name(raw_name)?;
    let digest = validate_sha256_digest(raw_digest)?.to_string();
    let canonical_ref = format!("{BERTH_IMAGE_PREFIX}{name}@{digest}");
    Ok(BerthImageRef {
        name,
        digest,
        canonical_ref,
    })
}

pub fn normalize_oci_os(raw: &str) -> String {
    raw.trim().to_ascii_lowercase()
}

pub fn normalize_oci_arch(raw: &str) -> String {
    match raw.trim().to_ascii_lowercase().as_str() {
        "x86_64" | "amd64" => "amd64".to_string(),
        "aarch64" | "arm64" => "arm64".to_string(),
        "armv7l" | "armhf" | "arm" => "arm".to_string(),
        "i386" | "i686" | "386" => "386".to_string(),
        other => other.to_string(),
    }
}

/// Parses a comma-separated `--allowed-images` value into rules.
/// Empty, whitespace-only, or `"none"` (case-insensitive) yields an empty vector (local-push-only mode).
pub fn parse_allowed_images_csv(raw: &str) -> Vec<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("none") {
        return Vec::new();
    }
    trimmed
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("none"))
        .map(ToString::to_string)
        .collect()
}

/// Classifies a node's remote `--allowed-images` policy into `LocalOnly`, `CuratedTrusted`,
/// or `CustomOrWildcard`.
pub fn classify_image_policy(allowed_patterns: &[String]) -> ImagePolicyTrust {
    let normalized: Vec<String> = allowed_patterns
        .iter()
        .map(|r| normalize_image_rule(r))
        .filter(|r| !r.is_empty())
        .collect();
    if normalized.is_empty() {
        return ImagePolicyTrust::LocalOnly;
    }
    let all_curated = normalized.iter().all(|rule| {
        if rule == "*" {
            return false;
        }
        let (host, rest_opt) = match rule.split_once('/') {
            Some((h, rest)) => (h, Some(rest)),
            None => (rule.as_str(), None),
        };
        if !DEFAULT_ALLOWED_IMAGES.contains(&host) {
            return false;
        }
        match rest_opt {
            None => true,
            Some(path) => !path.is_empty() && !path.contains('*') && !path.contains(".."),
        }
    });
    if all_curated {
        ImagePolicyTrust::CuratedTrusted
    } else {
        ImagePolicyTrust::CustomOrWildcard
    }
}

pub fn validate_image_ref(image: &str) -> ValidationResult<String> {
    if is_berth_image_ref(image) {
        return Ok(parse_berth_image_ref(image)?.canonical_ref);
    }
    Ok(parse_oci_image_ref(image)?.canonical_ref)
}

/// Authorizes either a Berth local-push image (`berth://<name>@sha256:<hex>`, which always
/// bypasses remote `--allowed-images` including local-push-only mode) or a remote OCI image ref.
pub fn check_deploy_image_allowed(
    allowed_patterns: &[String],
    image: &str,
) -> ValidationResult<ImageRefKind> {
    if is_berth_image_ref(image) {
        return Ok(ImageRefKind::BerthLocal(parse_berth_image_ref(image)?));
    }
    if !allowed_patterns.iter().any(|r| !r.trim().is_empty()) {
        return Err(err(
            "Remote OCI pulls are disabled on this server (local-push-only mode). Push your local image with `berth push` or `berth deploy --local`.",
        ));
    }
    check_image_allowed(allowed_patterns, image).map(ImageRefKind::Remote)
}

fn normalize_image_rule(raw_rule: &str) -> String {
    let trimmed = raw_rule.trim().trim_end_matches('/').to_ascii_lowercase();
    if trimmed.is_empty() || trimmed == "*" {
        return trimmed;
    }
    let (reg_raw, repo_opt) = match trimmed.split_once('/') {
        Some((r, rest)) => (r, Some(rest.trim_end_matches('/'))),
        None => (trimmed.as_str(), None),
    };
    let canonical_reg = if let Some(after) = reg_raw.strip_prefix('[') {
        if let Some((v6_part, rem)) = after.split_once(']') {
            if let Ok(v6) = v6_part.trim_end_matches('.').parse::<Ipv6Addr>() {
                format!("[{v6}]{rem}")
            } else {
                reg_raw.to_string()
            }
        } else {
            reg_raw.to_string()
        }
    } else if let Some((h, p)) = reg_raw.split_once(':') {
        format!("{}:{p}", h.trim_end_matches('.'))
    } else {
        let h = reg_raw.trim_end_matches('.');
        if h == "index.docker.io" || h == "registry-1.docker.io" {
            "docker.io".to_string()
        } else {
            h.to_string()
        }
    };
    match repo_opt {
        Some(rest) if !rest.is_empty() => format!("{canonical_reg}/{rest}"),
        _ => canonical_reg,
    }
}

/// Checks an OCI image reference against node-configured allowlist rules (`--allowed-images`).
/// Each rule may be:
/// - `*` -> allows any public OCI registry (blocks private/local registries and requires pre-pull DNS SSRF check)
/// - A registry host (`docker.io`, `ghcr.io`, `localhost:5000`, `100.64.0.5:5000`, `[::1]:5000`) -> exact `host[:port]` match
/// - A `registry/org` or `registry/org/repo` prefix -> exact repo match or any nested `<rule>/...`.
///
/// Explicit rules are evaluated before `*` and permit explicitly trusted private/LAN/Tailscale registries.
pub fn check_image_allowed(
    allowed_rules: &[String],
    image_ref: &str,
) -> ValidationResult<ImagePolicyMatch> {
    if allowed_rules.is_empty() {
        return Err(err(
            "No OCI image sources are allowed on this node; configure --allowed-images.",
        ));
    }
    let parsed = parse_oci_image_ref(image_ref)?;
    let mut has_wildcard = false;
    for raw_rule in allowed_rules {
        let rule = normalize_image_rule(raw_rule);
        if rule.is_empty() {
            continue;
        }
        if rule == "*" {
            has_wildcard = true;
            continue;
        }
        let matched = if !rule.contains('/') {
            parsed.registry == rule
        } else {
            parsed.canonical_repo == rule
                || parsed
                    .canonical_repo
                    .strip_prefix(&rule)
                    .is_some_and(|rest| rest.starts_with('/'))
        };
        if matched {
            return Ok(ImagePolicyMatch {
                parsed,
                matched_explicit_rule: true,
            });
        }
    }

    if has_wildcard {
        if !parsed.is_private_or_local {
            return Ok(ImagePolicyMatch {
                parsed,
                matched_explicit_rule: false,
            });
        }
        return Err(err(format!(
            "Image '{}' points to private or local registry '{}', which is blocked by wildcard '*' policy. Add '{}' explicitly to --allowed-images on berth-node to permit it.",
            parsed.raw, parsed.registry, parsed.registry
        )));
    }

    Err(err(format!(
        "Image '{}' (canonical '{}') is not permitted by this node's --allowed-images policy.",
        parsed.raw, parsed.canonical_repo
    )))
}

pub fn is_private_or_special_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, c, ..] = v4.octets();
            a == 0 // 0.0.0.0/8 ("this network", connects to loopback on Linux)
                || v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
                || (a == 100 && (64..=127).contains(&b)) // RFC 6598 CGNAT / Tailscale
                || (a == 192 && b == 0 && c == 0) // RFC 6890 192.0.0.0/24 IETF Protocol Assignments
                || (a == 192 && b == 0 && c == 2) // RFC 5737 192.0.2.0/24 TEST-NET-1
                || (a == 192 && b == 88 && c == 99) // RFC 3068 6to4 relay
                || (a == 198 && (b == 18 || b == 19)) // RFC 2544 benchmark / VM bridges
                || (a == 198 && b == 51 && c == 100) // RFC 5737 198.51.100.0/24 TEST-NET-2
                || (a == 203 && b == 0 && c == 113) // RFC 5737 203.0.113.0/24 TEST-NET-3
                || a >= 240 // Reserved Class E
        }
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_private_or_special_ip(IpAddr::V4(mapped));
            }
            let segs = v6.segments();
            let seg0 = segs[0];
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || segs[..6] == [0, 0, 0, 0, 0, 0] // ::/96 (includes ::, ::1, and deprecated IPv4-compatible ::w.x.y.z)
                || segs[..6] == [0, 0, 0, 0, 0xffff, 0] // ::ffff:0:0:0/96 RFC 2765 IPv4-translated
                || (seg0 == 0x0100 && segs[1] == 0 && segs[2] == 0 && segs[3] == 0) // 100::/64 RFC 6666 discard-only
                || (seg0 == 0x0064 && segs[1] == 0xff9b) // RFC 6052 / RFC 8215 NAT64
                || (seg0 == 0x2001 && segs[1] == 0x0000) // RFC 4380 Teredo
                || (seg0 == 0x2001 && segs[1] == 0x0db8) // Documentation
                || seg0 == 0x2002 // 6to4
                || (seg0 & 0xfe00) == 0xfc00 // fc00::/7 Unique Local
                || (seg0 & 0xffc0) == 0xfe80 // fe80::/10 Link-Local
                || (seg0 & 0xffc0) == 0xfec0 // fec0::/10 Deprecated Site-Local
        }
    }
}

pub fn validate_env_key(key: &str) -> ValidationResult<String> {
    let s = key.trim();
    if s.is_empty() || s.len() > 128 {
        return Err(err("Environment variable name must be 1-128 characters."));
    }
    let b = s.as_bytes();
    if !(b[0].is_ascii_alphabetic() || b[0] == b'_') {
        return Err(err(
            "Environment variable name must start with a letter or '_'.",
        ));
    }
    if !s.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_') {
        return Err(err(
            "Environment variable name may only contain letters, digits, and '_'.",
        ));
    }
    if RESERVED_ENV_KEYS.contains(&s) {
        return Err(err(format!("Environment variable '{s}' is reserved.")));
    }
    Ok(s.to_string())
}

pub fn validate_env_value(value: &str) -> ValidationResult<String> {
    if value.len() > 32_768 {
        return Err(err("Environment variable value exceeds 32768 bytes."));
    }
    if value.contains('\0') {
        return Err(err("Environment variable value cannot contain NUL bytes."));
    }
    Ok(value.to_string())
}

// ---------------------------------------------------------------------------
// Trusted Reverse-Proxy CIDR Matcher (IPv4 & IPv6)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IpNet {
    V4 { net: u32, mask: u32 },
    V6 { net: u128, mask: u128 },
}

impl IpNet {
    pub fn parse(raw: &str) -> ValidationResult<Self> {
        let trimmed = raw.trim();
        let (addr_str, prefix_opt) = match trimmed.split_once('/') {
            Some((a, p)) => (a.trim(), Some(p.trim())),
            None => (trimmed, None),
        };
        let ip: IpAddr = addr_str
            .parse()
            .map_err(|_| err(format!("Invalid IP/CIDR '{raw}'")))?;
        match ip {
            IpAddr::V4(v4) => {
                let prefix = match prefix_opt {
                    Some(p) => p
                        .parse::<u32>()
                        .ok()
                        .filter(|&n| n <= 32)
                        .ok_or_else(|| err(format!("Invalid IPv4 CIDR prefix in '{raw}'")))?,
                    None => 32,
                };
                let mask = if prefix == 0 {
                    0
                } else {
                    u32::MAX << (32 - prefix)
                };
                Ok(Self::V4 {
                    net: u32::from(v4) & mask,
                    mask,
                })
            }
            IpAddr::V6(v6) => {
                let prefix = match prefix_opt {
                    Some(p) => p
                        .parse::<u32>()
                        .ok()
                        .filter(|&n| n <= 128)
                        .ok_or_else(|| err(format!("Invalid IPv6 CIDR prefix in '{raw}'")))?,
                    None => 128,
                };
                let mask = if prefix == 0 {
                    0
                } else {
                    u128::MAX << (128 - prefix)
                };
                Ok(Self::V6 {
                    net: u128::from(v6) & mask,
                    mask,
                })
            }
        }
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self, ip) {
            (Self::V4 { net, mask }, IpAddr::V4(v4)) => (u32::from(v4) & *mask) == *net,
            (Self::V4 { net, mask }, IpAddr::V6(v6)) => v6
                .to_ipv4_mapped()
                .is_some_and(|v4| (u32::from(v4) & *mask) == *net),
            (Self::V6 { net, mask }, IpAddr::V6(v6)) => (u128::from(v6) & *mask) == *net,
            (Self::V6 { net, mask }, IpAddr::V4(v4)) => {
                (u128::from(v4.to_ipv6_mapped()) & *mask) == *net
            }
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct TrustedProxies {
    nets: Vec<IpNet>,
}

impl TrustedProxies {
    pub fn parse_csv(raw: &str) -> ValidationResult<Self> {
        let mut nets = Vec::new();
        for item in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            nets.push(IpNet::parse(item)?);
        }
        Ok(Self { nets })
    }

    /// Always trusts loopback peers, plus any explicitly configured proxy CIDRs.
    pub fn is_trusted(&self, ip: IpAddr) -> bool {
        if ip.is_loopback() {
            return true;
        }
        if let IpAddr::V6(v6) = ip {
            if let Some(v4) = v6.to_ipv4_mapped() {
                if v4.is_loopback() {
                    return true;
                }
            }
        }
        self.nets.iter().any(|net| net.contains(ip))
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn password_bounds_count_unicode_scalars() {
        assert!(validate_password(&"密".repeat(9)).is_err());
        assert!(validate_password(&"密".repeat(10)).is_ok());
        assert!(validate_password(&"🔒".repeat(128)).is_ok());
        assert!(validate_password(&"🔒".repeat(129)).is_err());
    }

    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn server_names_are_display_labels() {
        assert_eq!(
            validate_node_name("  新加坡 主机  ").unwrap(),
            "新加坡 主机"
        );
        assert_eq!(validate_node_name("SG_01").unwrap(), "SG_01");
        assert_eq!(validate_node_name("Home-PC").unwrap(), "Home-PC");
        assert!(validate_node_name("bad\nname").is_err());
        assert!(validate_node_name(&"x".repeat(41)).is_err());
    }

    #[test]
    fn usernames_validated_strictly() {
        assert_eq!(validate_username("admin").unwrap(), "admin");
        assert_eq!(
            validate_username(" alice.dev_1-ok ").unwrap(),
            "alice.dev_1-ok"
        );
        assert_eq!(validate_username("ab").unwrap(), "ab");
        assert!(validate_username("a").is_err());
        assert!(validate_username(&"a".repeat(33)).is_err());
        assert!(validate_username("Alice").is_err());
        assert!(validate_username("-alice").is_err());
        assert!(validate_username(".alice").is_err());
        assert!(validate_username("alice..bob").is_err());
        assert!(validate_username("alice/bob").is_err());
        assert!(validate_username("alice bob").is_err());
    }

    #[test]
    fn app_names_validated_strictly() {
        assert_eq!(validate_app_name("my-app-1").unwrap(), "my-app-1");
        assert_eq!(validate_app_name("a").unwrap(), "a");
        assert!(validate_app_name("-bad").is_err());
        assert!(validate_app_name("bad-").is_err());
        assert!(validate_app_name("BadCase").is_err());
        assert!(validate_app_name("admin").is_err());
        assert!(validate_app_name("api").is_err());
        assert!(validate_app_name("foo_bar").is_err());
    }

    #[test]
    fn domain_pattern_validation_and_formatting() {
        assert_eq!(
            validate_base_domain("https://Apps.Example.COM./").unwrap(),
            "apps.example.com"
        );
        assert_eq!(validate_base_domain("localhost").unwrap(), "localhost");
        assert!(validate_base_domain("").is_err());
        assert!(validate_base_domain("singlelabel").is_err());
        assert!(validate_base_domain("https://apps.example.com/path").is_err());

        // Shorthand bare domain normalizes to `{app}.<domain>`
        assert_eq!(
            validate_domain_pattern("Apps.Example.COM").unwrap(),
            "{app}.apps.example.com"
        );
        // Prefix, suffix, and combined patterns all sit in a single DNS label under `*.example.com`
        let p_pref = parse_domain_pattern("app-{app}.example.com").unwrap();
        assert_eq!(p_pref.prefix, "app-");
        assert_eq!(p_pref.suffix, "");
        assert_eq!(p_pref.parent_domain, "example.com");
        assert_eq!(p_pref.wildcard_domain(), "*.example.com");
        assert_eq!(p_pref.format_domain("demo"), "app-demo.example.com");

        let p_suf = parse_domain_pattern("{app}-app.example.com").unwrap();
        assert_eq!(p_suf.prefix, "");
        assert_eq!(p_suf.suffix, "-app");
        assert_eq!(p_suf.wildcard_domain(), "*.example.com");
        assert_eq!(p_suf.format_domain("demo"), "demo-app.example.com");

        let p_both = parse_domain_pattern("berth-{app}-svc.localhost").unwrap();
        assert_eq!(p_both.wildcard_domain(), "*.localhost");
        assert_eq!(p_both.format_domain("a"), "berth-a-svc.localhost");

        // Invalid patterns fail closed
        assert!(validate_domain_pattern("*.apps.example.com").is_err());
        assert!(validate_domain_pattern("apps.{app}.example.com").is_err());
        assert!(validate_domain_pattern("{app}.{app}.example.com").is_err());
        assert!(validate_domain_pattern("-{app}.example.com").is_err());
        assert!(validate_domain_pattern("{app}-.example.com").is_err());
        assert!(validate_domain_pattern("{app}").is_err());
        assert!(validate_domain_pattern("{other}.example.com").is_err());
        assert!(validate_domain_pattern("{app}.192.168.1.1").is_err());
        assert!(validate_domain_pattern("{app}.berth.8081").is_err());
        assert!(validate_domain_pattern("{app}.foo.0x10").is_err());
        assert!(
            validate_domain_pattern(&format!("{}-{{app}}.example.com", "a".repeat(23))).is_err()
        );

        // Overlong parent domain that cannot fit 63-byte label + parent in 253 chars
        let too_long = format!(
            "{}.{}.{}.example.com",
            "a".repeat(60),
            "b".repeat(60),
            "c".repeat(60),
        );
        let too_long = format!("{too_long}.{}", "d".repeat(30));
        assert!(validate_base_domain(&too_long).is_err());
        assert!(validate_domain_pattern(&format!("{{app}}.{too_long}")).is_err());
    }

    #[test]
    fn app_url_template_parsing_and_formatting() {
        // Explicit https with no port.
        let https = parse_app_url_template("https://{app}.apps.example.com").unwrap();
        assert_eq!(https.scheme, "https");
        assert_eq!(https.domain_pattern, "{app}.apps.example.com");
        assert_eq!(https.port, 0);

        // Explicit http with a non-default port.
        let http = parse_app_url_template("http://app-{app}.example.com:8080").unwrap();
        assert_eq!(http.scheme, "http");
        assert_eq!(http.domain_pattern, "app-{app}.example.com");
        assert_eq!(http.port, 8080);

        // https with a non-default port.
        let https_port = parse_app_url_template("https://{app}-app.example.com:8443").unwrap();
        assert_eq!(https_port.scheme, "https");
        assert_eq!(https_port.domain_pattern, "{app}-app.example.com");
        assert_eq!(https_port.port, 8443);

        // Scheme omitted defaults to https with the default port.
        let implicit = parse_app_url_template("{app}.apps.example.com").unwrap();
        assert_eq!(implicit.scheme, "https");
        assert_eq!(implicit.domain_pattern, "{app}.apps.example.com");
        assert_eq!(implicit.port, 0);

        // Bare shorthand is normalized, and schemes are case-insensitive.
        let shorthand = parse_app_url_template("HTTPS://Apps.Example.COM/").unwrap();
        assert_eq!(shorthand.scheme, "https");
        assert_eq!(shorthand.domain_pattern, "{app}.apps.example.com");
        assert_eq!(shorthand.port, 0);

        // Explicit default ports normalize to zero.
        assert_eq!(
            parse_app_url_template("https://{app}.apps.example.com:443")
                .unwrap()
                .port,
            0
        );
        assert_eq!(
            parse_app_url_template("http://{app}.apps.example.com:80")
                .unwrap()
                .port,
            0
        );

        // Strict rejection of paths, queries, fragments, userinfo, non-http schemes, bad ports,
        // whitespace, and shell metacharacters.
        assert!(parse_app_url_template("https://{app}.apps.example.com/foo").is_err());
        assert!(parse_app_url_template("https://{app}.apps.example.com?x=1").is_err());
        assert!(parse_app_url_template("https://{app}.apps.example.com#frag").is_err());
        assert!(parse_app_url_template("https://user@{app}.apps.example.com").is_err());
        assert!(parse_app_url_template("ftp://{app}.apps.example.com").is_err());
        assert!(parse_app_url_template("https://{app}.apps.example.com:0").is_err());
        assert!(parse_app_url_template("https://{app}.apps.example.com:65536").is_err());
        assert!(parse_app_url_template("https://{app}.apps.example.com:abc").is_err());
        assert!(parse_app_url_template("http://app-{app}.example.com:+8080").is_err());
        assert!(parse_app_url_template("https://{app}.apps.example.com:+443").is_err());
        assert!(parse_app_url_template(" https://{app}.apps.example.com").is_err());
        assert!(parse_app_url_template("https://{app}.apps.example.com ").is_err());
        assert!(parse_app_url_template("https://{app}.apps.example.com;rm").is_err());
        assert!(parse_app_url_template("").is_err());

        assert_eq!(
            format_app_url_template("https", "{app}.apps.example.com", 0),
            "https://{app}.apps.example.com"
        );
        assert_eq!(
            format_app_url_template("http", "app-{app}.example.com", 8080),
            "http://app-{app}.example.com:8080"
        );
        assert_eq!(
            format_app_url_template("https", "{app}-app.example.com", 8443),
            "https://{app}-app.example.com:8443"
        );
        assert_eq!(
            format_app_url_template("https", "{app}.apps.example.com", 443),
            "https://{app}.apps.example.com"
        );
        assert_eq!(format_app_url_template("https", "", 0), "");
        assert_eq!(format_app_url_template("https", "   ", 8080), "");
    }

    #[test]
    fn image_refs_syntax_private_classification_and_policy() {
        // Standard public references & normalization
        assert_eq!(
            validate_image_ref("ghcr.io/org/app:v1.2.3").unwrap(),
            "ghcr.io/org/app:v1.2.3"
        );
        assert_eq!(
            validate_image_ref("traefik/whoami:v1.10").unwrap(),
            "docker.io/traefik/whoami:v1.10"
        );
        // Tagless refs normalize explicitly to `:latest` so Docker Engine never pulls `--all-tags`.
        assert_eq!(
            validate_image_ref("alpine").unwrap(),
            "docker.io/library/alpine:latest"
        );
        assert_eq!(
            validate_image_ref("docker.io/alpine").unwrap(),
            "docker.io/library/alpine:latest"
        );
        assert_eq!(
            validate_image_ref("index.docker.io./alpine").unwrap(),
            "docker.io/library/alpine:latest"
        );
        let digest = "a".repeat(64);
        assert_eq!(
            validate_image_ref(&format!("alpine@sha256:{digest}")).unwrap(),
            format!("docker.io/library/alpine@sha256:{digest}")
        );
        assert!(validate_image_ref("alpine@sha256:deadbeef").is_err());
        assert!(validate_image_ref("-flag-injection").is_err());
        assert!(validate_image_ref("nginx; rm -rf /").is_err());
        assert!(validate_image_ref("docker.io/Org/App:1").is_err());

        // Single-label hosts without `:port` and ambiguous numeric shorthands remain rejected.
        assert!(parse_oci_image_ref("METADATA/v1:latest").is_err());
        assert!(parse_oci_image_ref("INTERNAL-HOST/repo:latest").is_err());
        assert!(parse_oci_image_ref("127.1/evil/img").is_err());
        assert!(parse_oci_image_ref("0x7f000001/evil/img").is_err());
        assert!(parse_oci_image_ref("2130706433/evil/img").is_err());
        assert!(parse_oci_image_ref("[8.8.8.8]/org/app:1").is_err());

        // Unconditionally blocked metadata & non-host IP ranges (even in syntax parsing)
        for blocked in [
            "0.0.0.0:5000/app:1",
            "0.1.2.3:5000/app:1",
            "169.254.169.254/latest/meta-data:1",
            "224.0.0.1:5000/app:1",
            "240.0.0.1:5000/app:1",
            "255.255.255.255:5000/app:1",
            "[::]:5000/app:1",
            "[fe80::1]:5000/app:1",
            "[ff02::1]:5000/app:1",
            "[100::1]:5000/app:1",
            "[::8.8.8.8]:5000/app:1",
            "[::ffff:0:8.8.8.8]:5000/app:1",
            "[::ffff:169.254.169.254]:5000/app:1",
            "[::ffff:0.0.0.1]:5000/app:1",
        ] {
            assert!(
                parse_oci_image_ref(blocked).is_err(),
                "expected unconditional rejection for {blocked}"
            );
        }

        // Syntactically valid public IPv6 & non-reserved 192.0.x.x IPv4
        let pub_v6 = parse_oci_image_ref("[2606:4700::1]:5000/org/app:1").unwrap();
        assert!(!pub_v6.is_private_or_local);
        assert_eq!(pub_v6.registry, "[2606:4700::1]:5000");
        assert_eq!(pub_v6.registry_host, "2606:4700::1");
        assert_eq!(pub_v6.registry_port, Some(5000));

        let pub_192 = parse_oci_image_ref("192.0.78.24:5000/org/app:1").unwrap();
        assert!(!pub_192.is_private_or_local);

        // Syntactically valid private/local registries parse cleanly with `is_private_or_local = true`
        for priv_ref in [
            "localhost:5000/org/app:1",
            "sub.localhost:5000/org/app:1",
            "registry.local/org/app:1",
            "registry.internal:5000/org/app:1",
            "internal-reg:5000/org/app:1",
            "127.0.0.1:5000/org/app:1",
            "[::1]:5000/org/app:1",
            "[::ffff:127.0.0.1]:5000/org/app:1",
            "10.0.0.5:5000/org/app:1",
            "192.168.1.10:5000/org/app:1",
            "100.64.0.5:5000/org/app:1",
            "[fd00::5]:5000/org/app:1",
        ] {
            let parsed = parse_oci_image_ref(priv_ref)
                .unwrap_or_else(|e| panic!("expected syntactic acceptance for {priv_ref}: {e}"));
            assert!(
                parsed.is_private_or_local,
                "expected is_private_or_local=true for {priv_ref}"
            );
        }

        // Wildcard `*` allows any public registry (matched_explicit_rule = false) and blocks private/local
        let wildcard = vec!["*".to_string()];
        let quay = check_image_allowed(&wildcard, "quay.io/org/app:1").unwrap();
        assert!(!quay.matched_explicit_rule);
        assert_eq!(quay.parsed.registry_host, "quay.io");
        assert!(check_image_allowed(&wildcard, "alpine:3.20").is_ok());
        assert!(check_image_allowed(&wildcard, "192.0.78.24:5000/org/app:1").is_ok());
        assert!(check_image_allowed(&wildcard, "localhost:5000/org/app:1").is_err());
        assert!(check_image_allowed(&wildcard, "127.0.0.1:5000/org/app:1").is_err());
        assert!(check_image_allowed(&wildcard, "100.64.0.5:5000/org/app:1").is_err());
        assert!(check_image_allowed(&wildcard, "registry.internal:5000/org/app:1").is_err());
        assert!(check_image_allowed(&wildcard, "internal-reg:5000/org/app:1").is_err());

        // Wildcard + explicit private registry: explicit rule wins and port-pins strictly!
        let mixed = vec![
            "*".to_string(),
            "localhost:5000".to_string(),
            "100.64.0.5:5000".to_string(),
            "[0:0:0:0:0:0:0:1]:5000".to_string(),
        ];
        let local_ok = check_image_allowed(&mixed, "localhost:5000/team/app:1").unwrap();
        assert!(local_ok.matched_explicit_rule);
        let ts_ok = check_image_allowed(&mixed, "100.64.0.5:5000/team/app:1").unwrap();
        assert!(ts_ok.matched_explicit_rule);
        let v6_ok = check_image_allowed(&mixed, "[::1]:5000/team/app:1").unwrap();
        assert!(v6_ok.matched_explicit_rule);
        // Different port on the same loopback/Tailscale host MUST still be rejected
        assert!(check_image_allowed(&mixed, "localhost:8081/team/app:1").is_err());
        assert!(check_image_allowed(&mixed, "100.64.0.5:2375/team/app:1").is_err());
        // Public registry still falls through to wildcard `*` (matched_explicit_rule = false)
        let pub_ok = check_image_allowed(&mixed, "gcr.io/distroless/static:nonroot").unwrap();
        assert!(!pub_ok.matched_explicit_rule);

        // Docker Hub alias normalization inside rules
        let alias_rules = vec![
            "index.docker.io".to_string(),
            "registry-1.docker.io/library".to_string(),
        ];
        assert!(
            check_image_allowed(&alias_rules, "alpine:3.20")
                .unwrap()
                .matched_explicit_rule
        );
        assert!(
            check_image_allowed(&alias_rules, "docker.io/org/app:1")
                .unwrap()
                .matched_explicit_rule
        );

        // Prefix rules
        let org_rules = vec![
            "ghcr.io/my-org".to_string(),
            "docker.io/traefik/whoami".to_string(),
            "registry-1.docker.io/library".to_string(),
        ];
        assert!(
            check_image_allowed(&org_rules, "ghcr.io/my-org/web:v1")
                .unwrap()
                .matched_explicit_rule
        );
        assert!(check_image_allowed(&org_rules, "ghcr.io/my-org-evil/web:v1").is_err());
        assert!(check_image_allowed(&org_rules, "ghcr.io/other/web:v1").is_err());
        assert!(
            check_image_allowed(&org_rules, "traefik/whoami:v1.10")
                .unwrap()
                .matched_explicit_rule
        );
        assert!(
            check_image_allowed(&org_rules, "nginx:alpine")
                .unwrap()
                .matched_explicit_rule
        );

        // Empty rules fail closed
        assert!(check_image_allowed(&[], "alpine:3.20").is_err());
        assert!(check_image_allowed(&["  ".to_string()], "alpine:3.20").is_err());
    }

    #[test]
    fn berth_image_refs_digests_os_arch_and_policy_classification() {
        let hex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let digest = format!("sha256:{hex}");
        assert_eq!(validate_sha256_digest(&digest).unwrap(), digest);
        assert!(validate_sha256_digest(&format!("sha256:{}", hex.to_ascii_uppercase())).is_err());
        assert!(validate_sha256_digest(&format!(" {digest}")).is_err());
        assert!(validate_sha256_digest("sha256:abcd").is_err());
        assert!(validate_sha256_digest("md5:0123456789abcdef0123456789abcdef").is_err());

        let ref_str = format!("berth://my_app-1.0@{digest}");
        assert!(is_berth_image_ref(&ref_str));
        assert!(!is_berth_image_ref("ghcr.io/org/app:v1"));
        let parsed = parse_berth_image_ref(&format!("  {ref_str}  ")).unwrap();
        assert_eq!(parsed.name, "my_app-1.0");
        assert_eq!(parsed.digest, digest);
        assert_eq!(parsed.canonical_ref, ref_str);
        assert_eq!(validate_image_ref(&ref_str).unwrap(), ref_str);
        assert_eq!(
            validate_image_ref("alpine:3.20").unwrap(),
            "docker.io/library/alpine:3.20"
        );

        // Invalid berth:// refs rejected
        for bad in [
            format!("berth://@{digest}"),
            format!("berth://-bad@{digest}"),
            format!("berth://BadCase@{digest}"),
            format!("berth://a..b@{digest}"),
            format!("berth://org/app@{digest}"),
            format!("berth://{}@{digest}", "a".repeat(64)),
            "berth://my-app@sha256:short".to_string(),
            format!("berth://my-app@{digest}@extra"),
            "berth://my-app".to_string(),
        ] {
            assert!(
                parse_berth_image_ref(&bad).is_err(),
                "expected rejection for {bad}"
            );
            assert!(
                validate_image_ref(&bad).is_err(),
                "expected validate_image_ref rejection for {bad}"
            );
        }

        // OS / Arch normalization
        assert_eq!(normalize_oci_os(" Linux "), "linux");
        assert_eq!(normalize_oci_arch("x86_64"), "amd64");
        assert_eq!(normalize_oci_arch("AMD64"), "amd64");
        assert_eq!(normalize_oci_arch("aarch64"), "arm64");
        assert_eq!(normalize_oci_arch("arm64"), "arm64");
        assert_eq!(normalize_oci_arch("armv7l"), "arm");
        assert_eq!(normalize_oci_arch("armhf"), "arm");
        assert_eq!(normalize_oci_arch("i686"), "386");
        assert_eq!(normalize_oci_arch("riscv64"), "riscv64");

        // CSV parsing
        assert!(parse_allowed_images_csv("").is_empty());
        assert!(parse_allowed_images_csv("   ").is_empty());
        assert!(parse_allowed_images_csv("none").is_empty());
        assert!(parse_allowed_images_csv("NONE").is_empty());
        let defaults = parse_allowed_images_csv(DEFAULT_ALLOWED_IMAGES_CSV);
        assert_eq!(defaults.len(), DEFAULT_ALLOWED_IMAGES.len());
        assert_eq!(
            classify_image_policy(&defaults),
            ImagePolicyTrust::CuratedTrusted
        );

        // Policy classification
        assert_eq!(classify_image_policy(&[]), ImagePolicyTrust::LocalOnly);
        assert_eq!(
            classify_image_policy(&["  ".into()]),
            ImagePolicyTrust::LocalOnly
        );
        assert_eq!(
            classify_image_policy(&[
                "index.docker.io/library".into(),
                "ghcr.io/my-org".into(),
                "public.ecr.aws/docker".into(),
            ]),
            ImagePolicyTrust::CuratedTrusted
        );
        assert_eq!(
            classify_image_policy(&["*".into()]),
            ImagePolicyTrust::CustomOrWildcard
        );
        assert_eq!(
            classify_image_policy(&["docker.io".into(), "registry.corp.example".into()]),
            ImagePolicyTrust::CustomOrWildcard
        );
        assert_eq!(
            classify_image_policy(&["localhost:5000".into()]),
            ImagePolicyTrust::CustomOrWildcard
        );
        assert_eq!(
            classify_image_policy(&["ghcr.io/*".into()]),
            ImagePolicyTrust::CustomOrWildcard
        );

        // check_deploy_image_allowed: berth:// always allowed (even in LocalOnly mode!), remote governed by policy
        assert_eq!(
            check_deploy_image_allowed(&[], &ref_str).unwrap(),
            ImageRefKind::BerthLocal(parsed.clone())
        );
        assert!(check_deploy_image_allowed(&[], "alpine:3.20").is_err());
        assert!(matches!(
            check_deploy_image_allowed(&defaults, "ghcr.io/org/app:v1").unwrap(),
            ImageRefKind::Remote(m) if m.matched_explicit_rule
        ));
        assert!(check_deploy_image_allowed(&defaults, "registry.evil.example/app:1").is_err());
        assert_eq!(
            check_deploy_image_allowed(&defaults, &ref_str).unwrap(),
            ImageRefKind::BerthLocal(parsed)
        );
    }

    #[test]
    fn private_or_special_ip_precision() {
        // Public IPs that must NOT be falsely blocked
        for public in [
            "1.1.1.1",
            "8.8.8.8",
            "192.0.78.24",
            "192.0.1.1",
            "2606:4700::1",
        ] {
            let ip: IpAddr = public.parse().unwrap();
            assert!(
                !is_private_or_special_ip(ip),
                "expected public IP: {public}"
            );
        }
        // Special / private / reserved IPs that MUST be blocked
        for special in [
            "0.0.0.0",
            "0.10.20.30",
            "127.0.0.1",
            "10.0.0.1",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "100.127.255.254",
            "192.0.0.1",
            "192.0.2.1",
            "192.88.99.1",
            "198.18.0.1",
            "198.51.100.1",
            "203.0.113.1",
            "224.0.0.1",
            "240.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "::8.8.8.8",
            "::ffff:0:8.8.8.8",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "100::1",
            "64:ff9b::8.8.8.8",
            "2001::1",
            "2001:db8::1",
            "2002::1",
            "fc00::1",
            "fd00::1",
            "fe80::1",
            "fec0::1",
            "ff02::1",
        ] {
            let ip: IpAddr = special.parse().unwrap();
            assert!(
                is_private_or_special_ip(ip),
                "expected private/special IP: {special}"
            );
        }
    }

    #[test]
    fn env_keys_reserve_port_and_berth_vars() {
        assert!(validate_env_key("PORT").is_err());
        assert!(validate_env_key("BERTH_APP").is_err());
        assert!(validate_env_key("BERTH_RELEASE").is_err());
        assert_eq!(validate_env_key("DATABASE_URL").unwrap(), "DATABASE_URL");
    }

    #[test]
    fn trusted_proxies_matches_loopback_and_cidrs() {
        let tp = TrustedProxies::parse_csv("10.0.0.0/8, 2001:db8:1::/48").unwrap();
        assert!(tp.is_trusted(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        assert!(tp.is_trusted(IpAddr::V6(Ipv6Addr::LOCALHOST)));
        assert!(tp.is_trusted("10.24.0.5".parse().unwrap()));
        assert!(!tp.is_trusted("192.168.1.5".parse().unwrap()));
        assert!(tp.is_trusted("2001:db8:1::42".parse().unwrap()));
        assert!(!tp.is_trusted("2001:db8:2::42".parse().unwrap()));
    }

    #[test]
    fn validate_node_name_reserves_none_sentinel() {
        assert!(validate_node_name("(none)").is_err());
        assert!(validate_node_name("(NONE)").is_err());
        assert!(validate_node_name(" (None) ").is_err());
        assert_eq!(validate_node_name("prod-1").unwrap(), "prod-1");
    }

    #[test]
    fn hub_public_url_validates_strict_origin_and_rejects_paths_or_injection() {
        assert!(validate_hub_public_url("").is_err());
        assert!(validate_hub_public_url("   ").is_err());
        assert_eq!(
            validate_hub_public_url("HTTPS://Berth.Example.COM:443/").unwrap(),
            "https://berth.example.com"
        );
        assert_eq!(
            validate_hub_public_url("http://127.0.0.1:8081/").unwrap(),
            "http://127.0.0.1:8081"
        );
        assert_eq!(
            validate_hub_public_url("https://[::1]:8443").unwrap(),
            "https://[::1]:8443"
        );
        assert!(validate_hub_public_url("berth.example.com").is_err());
        assert!(validate_hub_public_url("https://berth.example.com/subpath").is_err());
        assert!(validate_hub_public_url("https://berth.example.com?x=1").is_err());
        assert!(validate_hub_public_url("https://user@berth.example.com").is_err());
        assert!(validate_hub_public_url("https://berth.example.com;rm").is_err());
        assert!(validate_hub_public_url("https://berth.example.com:+8081").is_err());
        assert!(validate_hub_public_url("http://127.0.0.1:+8080").is_err());
        assert!(validate_hub_public_url("https://[::1]:+8081").is_err());
        assert!(validate_hub_public_url("https://berth.example.com:").is_err());
        assert!(validate_hub_public_url("http://192.168.1.999:8081").is_err());
        assert!(validate_hub_public_url("http://09.0.0.1:8081").is_err());
        assert!(validate_hub_public_url("http://010.0.0.1:8081").is_err());
        assert!(validate_hub_public_url("http://127.0.0.01:8081").is_err());
        assert!(validate_hub_public_url("http://127.1:8081").is_err());
        assert!(validate_hub_public_url("https://berth.8081").is_err());
        assert!(validate_hub_public_url("https://berth.0x10").is_err());
        assert!(validate_hub_public_url("https://berth.0x").is_err());
    }
}
