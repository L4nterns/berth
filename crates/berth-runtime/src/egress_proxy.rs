use crate::wait_flag_true;
use anyhow::{anyhow, Context, Result};
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine;
use berth_common::{
    constant_time_eq, is_ambiguous_numeric_host, is_private_or_special_ip, validate_hostname,
};
use rand::RngCore;
use std::collections::HashSet;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{watch, Semaphore};
use tracing::debug;

const MAX_HEADER_BYTES: usize = 16 * 1024;
const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(10);
const DNS_LOOKUP_TIMEOUT: Duration = Duration::from_secs(5);
const UPSTREAM_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const STREAM_IDLE_TIMEOUT: Duration = Duration::from_secs(300);
const CONNECT_HALF_CLOSE_LINGER: Duration = Duration::from_secs(10);
const HTTP_CLIENT_LINGER_AFTER_UPSTREAM_EOF: Duration = Duration::from_secs(2);
const OVERLOAD_WRITE_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_CONCURRENT_CONNS_PER_APP: usize = 64;
const MAX_DIAL_ADDRS: usize = 4;
const PROXY_USERNAME: &str = "berth";
const PROXY_TOKEN_BYTES: usize = 24; // 48 lowercase hex chars

/// Built-in SSRF-filtering HTTP/HTTPS egress proxy bound exclusively to a container's
/// `internal: true` Docker bridge gateway IP.
///
/// Guarantees:
/// - Containers remain on `internal: true` bridges (zero host firewall rules, zero raw NAT/UDP).
/// - Every connection requires a per-container CSPRNG `Proxy-Authorization: Basic` token.
/// - Only destination ports 80 and 443 are permitted.
/// - Every literal IP and EVERY DNS-resolved IP is checked against `is_private_or_special_ip`,
///   and upstream TCP connections dial the validated `SocketAddr` directly (eliminating DNS rebinding).
/// - `Proxy-Authorization` and hop-by-hop headers are stripped before forwarding plain HTTP requests.
pub struct EgressProxyHandle {
    bind_addr: SocketAddr,
    token: String,
    shutdown_tx: watch::Sender<bool>,
    task: tokio::task::JoinHandle<()>,
}

impl EgressProxyHandle {
    /// Starts a new SSRF-filtering egress proxy bound on `<gateway_ip>:0` with a fresh CSPRNG token.
    pub async fn start(gateway_ip: IpAddr) -> Result<Self> {
        let mut raw = [0u8; PROXY_TOKEN_BYTES];
        rand::rngs::OsRng.fill_bytes(&mut raw);
        let token = hex::encode(raw);
        Self::start_on(SocketAddr::new(gateway_ip, 0), token).await
    }

    /// Starts (or restores after daemon restart) an egress proxy on an exact `(gateway_ip, port)`
    /// with the given authentication token.
    pub async fn start_on(bind_addr: SocketAddr, token: String) -> Result<Self> {
        Self::start_inner(bind_addr, token, false).await
    }

    #[cfg(test)]
    async fn start_for_test(
        bind_addr: SocketAddr,
        token: String,
        allow_loopback_upstream: bool,
    ) -> Result<Self> {
        Self::start_inner(bind_addr, token, allow_loopback_upstream).await
    }

    async fn start_inner(
        bind_addr: SocketAddr,
        token: String,
        #[cfg(test)] allow_loopback_upstream: bool,
        #[cfg(not(test))] _allow_loopback_upstream: bool,
    ) -> Result<Self> {
        if token.is_empty() {
            return Err(anyhow!("Egress proxy token cannot be empty"));
        }
        let listener = TcpListener::bind(bind_addr)
            .await
            .with_context(|| format!("Failed to bind Berth egress proxy on {bind_addr}"))?;
        let local_addr = listener.local_addr()?;
        let expected_creds = Arc::new(format!("{PROXY_USERNAME}:{token}").into_bytes());
        let sem = Arc::new(Semaphore::new(MAX_CONCURRENT_CONNS_PER_APP));
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

        #[cfg(not(test))]
        let allow_loopback = false;
        #[cfg(test)]
        let allow_loopback = allow_loopback_upstream;

        let task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    accept = listener.accept() => {
                        let Ok((stream, _peer)) = accept else {
                            continue;
                        };
                        let Ok(permit) = Arc::clone(&sem).try_acquire_owned() else {
                            let mut s = stream;
                            tokio::spawn(async move {
                                let _ = tokio::time::timeout(
                                    OVERLOAD_WRITE_TIMEOUT,
                                    write_http_error(
                                        &mut s,
                                        503,
                                        "Service Unavailable",
                                        "Too many concurrent egress proxy connections",
                                    ),
                                )
                                .await;
                            });
                            continue;
                        };
                        let creds = Arc::clone(&expected_creds);
                        let mut conn_shutdown = shutdown_rx.clone();
                        tokio::spawn(async move {
                            let _permit = permit;
                            tokio::select! {
                                biased;
                                _ = wait_flag_true(&mut conn_shutdown) => {}
                                _ = handle_client(stream, &creds, allow_loopback) => {}
                            }
                        });
                    }
                }
            }
        });

        Ok(Self {
            bind_addr: local_addr,
            token,
            shutdown_tx,
            task,
        })
    }

    pub fn bind_addr(&self) -> SocketAddr {
        self.bind_addr
    }

    pub fn proxy_url(&self) -> String {
        let host_port = match self.bind_addr {
            SocketAddr::V4(v4) => format!("{}:{}", v4.ip(), v4.port()),
            SocketAddr::V6(v6) => format!("[{}]:{}", v6.ip(), v6.port()),
        };
        format!("http://{PROXY_USERNAME}:{}@{host_port}", self.token)
    }
}

impl Drop for EgressProxyHandle {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
        self.task.abort();
    }
}

/// Parses a previously injected `HTTP_PROXY=http://berth:<48-hex>@<gateway_ip>:<port>` container
/// env entry so `berth-node` can seamlessly re-bind the proxy on daemon restart for still-running
/// containers without restarting them.
pub fn parse_berth_proxy_env(
    env_entries: &[String],
    expected_gateway_ip: IpAddr,
) -> Option<(SocketAddr, String)> {
    for entry in env_entries {
        let Some(val) = entry.strip_prefix("HTTP_PROXY=") else {
            continue;
        };
        let Some(rest) = val.strip_prefix("http://berth:") else {
            continue;
        };
        let Some((token, host_port)) = rest.split_once('@') else {
            continue;
        };
        if token.len() != PROXY_TOKEN_BYTES * 2
            || !token
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            continue;
        }
        let Ok(addr) = host_port.parse::<SocketAddr>() else {
            continue;
        };
        if addr.ip() == expected_gateway_ip && addr.port() > 0 {
            return Some((addr, token.to_string()));
        }
    }
    None
}

fn verify_proxy_auth(headers: &[(String, String)], expected_creds: &[u8]) -> bool {
    for (name, val) in headers {
        if !name.eq_ignore_ascii_case("proxy-authorization") {
            continue;
        }
        let mut parts = val.trim().splitn(2, char::is_whitespace);
        let Some(scheme) = parts.next() else {
            continue;
        };
        let Some(b64) = parts.next().map(str::trim) else {
            continue;
        };
        if !scheme.eq_ignore_ascii_case("basic") || b64.is_empty() {
            continue;
        }
        if let Ok(decoded) = BASE64_STANDARD.decode(b64) {
            if constant_time_eq(&decoded, expected_creds) {
                return true;
            }
        }
    }
    false
}

fn is_allowed_egress_port(port: u16, allow_loopback: bool) -> bool {
    if port == 80 || port == 443 {
        return true;
    }
    #[cfg(test)]
    if allow_loopback && port >= 1024 {
        return true;
    }
    let _ = allow_loopback;
    false
}

fn is_blocked_hostname_suffix(host_lower: &str) -> bool {
    host_lower == "localhost"
        || host_lower.ends_with(".localhost")
        || host_lower.ends_with(".local")
        || host_lower.ends_with(".internal")
        || host_lower.ends_with(".home.arpa")
}

/// Resolves and strictly validates that every target IP is a public routable IP address
/// (blocking RFC1918, loopback, link-local / cloud IMDS `169.254.169.254`, CGNAT, multicast,
/// unspecified, IPv4-mapped IPv6, NAT64, ULA, and local DNS suffixes).
async fn resolve_and_validate_target(
    raw_host: &str,
    port: u16,
    allow_loopback: bool,
) -> std::result::Result<Vec<SocketAddr>, (u16, &'static str, String)> {
    if !is_allowed_egress_port(port, allow_loopback) {
        return Err((
            403,
            "Forbidden",
            format!("Outbound port {port} is blocked by Berth egress policy (only ports 80 and 443 are permitted)."),
        ));
    }

    let trimmed = raw_host.trim();
    if trimmed.is_empty()
        || trimmed.len() > 255
        || trimmed.bytes().any(|b| b <= 0x20 || b == 0x7f)
        || trimmed.contains('@')
        || trimmed.contains('/')
    {
        return Err((400, "Bad Request", "Invalid target host.".into()));
    }

    // Handle bracketed IPv6 or literal IPv4/IPv6 first.
    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);

    if let Ok(ip) = unbracketed.parse::<IpAddr>() {
        if !allow_loopback && is_private_or_special_ip(ip) {
            return Err((
                403,
                "Forbidden",
                format!("Destination IP {ip} is blocked by Berth SSRF egress policy."),
            ));
        }
        #[cfg(test)]
        if allow_loopback && !ip.is_loopback() && is_private_or_special_ip(ip) {
            return Err((
                403,
                "Forbidden",
                format!("Destination IP {ip} is blocked by Berth SSRF egress policy."),
            ));
        }
        return Ok(vec![SocketAddr::new(ip, port)]);
    }

    // Bracketed host MUST be a valid IPv6 literal.
    if trimmed.starts_with('[') || trimmed.ends_with(']') {
        let _ = unbracketed.parse::<Ipv6Addr>().map_err(|_| {
            (
                400,
                "Bad Request",
                "Bracketed host must be a valid IPv6 address.".to_string(),
            )
        })?;
    }

    let host_lower = trimmed.trim_end_matches('.').to_ascii_lowercase();
    if is_ambiguous_numeric_host(&host_lower) {
        return Err((
            403,
            "Forbidden",
            "Ambiguous numeric host shorthands are blocked by Berth SSRF egress policy.".into(),
        ));
    }
    if !allow_loopback && is_blocked_hostname_suffix(&host_lower) {
        return Err((
            403,
            "Forbidden",
            format!("Destination host '{host_lower}' is blocked by Berth SSRF egress policy."),
        ));
    }
    if !(allow_loopback && host_lower == "localhost") {
        validate_hostname(&host_lower).map_err(|_| {
            (
                400,
                "Bad Request",
                format!("Invalid destination hostname '{host_lower}'."),
            )
        })?;
    }

    let resolved = tokio::time::timeout(
        DNS_LOOKUP_TIMEOUT,
        tokio::net::lookup_host((host_lower.as_str(), port)),
    )
    .await
    .map_err(|_| {
        (
            504,
            "Gateway Timeout",
            format!("DNS lookup timed out for '{host_lower}'."),
        )
    })?
    .map_err(|_| {
        (
            502,
            "Bad Gateway",
            format!("DNS lookup failed for '{host_lower}'."),
        )
    })?;

    let mut addrs = Vec::new();
    for sa in resolved {
        let ip = sa.ip();
        let blocked = if allow_loopback {
            !ip.is_loopback() && is_private_or_special_ip(ip)
        } else {
            is_private_or_special_ip(ip)
        };
        if blocked {
            return Err((
                403,
                "Forbidden",
                format!(
                    "Destination '{host_lower}' resolved to private/special IP {ip}, blocked by Berth SSRF egress policy."
                ),
            ));
        }
        if !addrs.contains(&sa) {
            addrs.push(sa);
        }
    }

    if addrs.is_empty() {
        return Err((
            502,
            "Bad Gateway",
            format!("Destination '{host_lower}' resolved to no addresses."),
        ));
    }
    addrs.truncate(MAX_DIAL_ADDRS);
    Ok(addrs)
}

fn parse_connect_authority(authority: &str) -> Option<(String, u16)> {
    let s = authority.trim();
    if s.is_empty() || s.contains('@') || s.contains('/') || s.contains('?') || s.contains('#') {
        return None;
    }
    if let Some(after) = s.strip_prefix('[') {
        let (v6, rest) = after.split_once(']')?;
        let port_str = rest.strip_prefix(':')?;
        let port: u16 = port_str.parse().ok()?;
        if port == 0 {
            return None;
        }
        return Some((format!("[{v6}]"), port));
    }
    let (host, port_str) = s.rsplit_once(':')?;
    if host.is_empty() || host.contains(':') {
        return None;
    }
    let port: u16 = port_str.parse().ok()?;
    if port == 0 {
        return None;
    }
    Some((host.to_string(), port))
}

struct ParsedHttpTarget {
    host: String,
    port: u16,
    host_header: String,
    origin_path: String,
}

fn parse_http_absolute_uri(uri: &str) -> std::result::Result<ParsedHttpTarget, &'static str> {
    let rest = uri
        .get(..7)
        .filter(|prefix| prefix.eq_ignore_ascii_case("http://"))
        .map(|_| &uri[7..])
        .ok_or("Only absolute http:// URLs or HTTPS CONNECT tunnels are supported.")?;

    let (authority, path_and_query) = match rest.find(['/', '?']) {
        Some(idx) => {
            let (auth, tail) = rest.split_at(idx);
            let path = if tail.starts_with('?') {
                format!("/{tail}")
            } else {
                tail.to_string()
            };
            (auth, path)
        }
        None => (rest, "/".to_string()),
    };

    // Strip any fragment (never sent on wire to origin) and forbid control/whitespace characters.
    let origin_path = path_and_query.split('#').next().unwrap_or("/").to_string();
    if origin_path.is_empty()
        || !origin_path.starts_with('/')
        || origin_path.bytes().any(|b| b <= 0x20 || b == 0x7f)
    {
        return Err("Invalid request target path.");
    }

    if authority.is_empty() || authority.contains('@') {
        return Err("Invalid URL authority (userinfo '@' is not allowed).");
    }

    let (host, port) = if let Some(after) = authority.strip_prefix('[') {
        let Some((v6, rem)) = after.split_once(']') else {
            return Err("Malformed IPv6 host in URL.");
        };
        let port = if rem.is_empty() {
            80
        } else if let Some(p_str) = rem.strip_prefix(':') {
            p_str
                .parse::<u16>()
                .ok()
                .filter(|&p| p > 0)
                .ok_or("Invalid port in URL.")?
        } else {
            return Err("Malformed IPv6 authority in URL.");
        };
        (format!("[{v6}]"), port)
    } else if let Some((h, p_str)) = authority.rsplit_once(':') {
        if h.is_empty() || h.contains(':') {
            return Err("Malformed host:port in URL.");
        }
        let port = p_str
            .parse::<u16>()
            .ok()
            .filter(|&p| p > 0)
            .ok_or("Invalid port in URL.")?;
        (h.to_string(), port)
    } else {
        (authority.to_string(), 80)
    };

    let host_header = if port == 80 {
        host.clone()
    } else {
        format!("{host}:{port}")
    };

    Ok(ParsedHttpTarget {
        host,
        port,
        host_header,
        origin_path,
    })
}

async fn connect_validated_addrs(addrs: &[SocketAddr]) -> std::io::Result<TcpStream> {
    let mut last_err = std::io::Error::new(
        std::io::ErrorKind::AddrNotAvailable,
        "no validated upstream addresses",
    );
    let deadline = tokio::time::Instant::now() + UPSTREAM_CONNECT_TIMEOUT;
    for &addr in addrs {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "upstream connect timed out",
            ));
        }
        match tokio::time::timeout(remaining, TcpStream::connect(addr)).await {
            Ok(Ok(stream)) => {
                let _ = stream.set_nodelay(true);
                return Ok(stream);
            }
            Ok(Err(e)) => last_err = e,
            Err(_) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "upstream connect timed out",
                ));
            }
        }
    }
    Err(last_err)
}

async fn write_http_error(
    stream: &mut TcpStream,
    code: u16,
    reason: &str,
    body: &str,
) -> std::io::Result<()> {
    let extra = if code == 407 {
        "Proxy-Authenticate: Basic realm=\"berth-egress\"\r\n"
    } else {
        ""
    };
    let resp = format!(
        "HTTP/1.1 {code} {reason}\r\n{extra}Content-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(resp.as_bytes()).await?;
    stream.shutdown().await
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n").map(|i| i + 4)
}

async fn read_request_head(stream: &mut TcpStream) -> std::result::Result<(Vec<u8>, usize), u16> {
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 2048];
    let deadline = tokio::time::Instant::now() + HEADER_READ_TIMEOUT;
    loop {
        if let Some(end) = find_header_end(&buf) {
            return Ok((buf, end));
        }
        if buf.len() >= MAX_HEADER_BYTES {
            return Err(431);
        }
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        if rem.is_zero() {
            return Err(408);
        }
        match tokio::time::timeout(rem, stream.read(&mut chunk)).await {
            Ok(Ok(0)) => return Err(400),
            Ok(Ok(n)) => {
                buf.extend_from_slice(&chunk[..n]);
                if buf.len() > MAX_HEADER_BYTES && find_header_end(&buf).is_none() {
                    return Err(431);
                }
            }
            Ok(Err(_)) => return Err(400),
            Err(_) => return Err(408),
        }
    }
}

async fn copy_with_idle_timeout<R, W>(mut reader: R, mut writer: W) -> std::io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buf = vec![0u8; 16 * 1024];
    loop {
        let n = match tokio::time::timeout(STREAM_IDLE_TIMEOUT, reader.read(&mut buf)).await {
            Ok(Ok(0)) => {
                let _ = writer.shutdown().await;
                return Ok(());
            }
            Ok(Ok(n)) => n,
            Ok(Err(e)) => return Err(e),
            Err(_) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "proxy stream idle timeout",
                ));
            }
        };
        tokio::time::timeout(STREAM_IDLE_TIMEOUT, writer.write_all(&buf[..n]))
            .await
            .map_err(|_| {
                std::io::Error::new(std::io::ErrorKind::TimedOut, "proxy write timed out")
            })??;
    }
}

#[derive(Copy, Clone)]
enum RelayMode {
    Connect,
    PlainHttp,
}

async fn relay_bidirectional(client: TcpStream, upstream: TcpStream, mode: RelayMode) {
    let (cr, cw) = client.into_split();
    let (ur, uw) = upstream.into_split();
    let c2u = copy_with_idle_timeout(cr, uw);
    let u2c = copy_with_idle_timeout(ur, cw);
    tokio::pin!(c2u);
    tokio::pin!(u2c);

    tokio::select! {
        res = &mut c2u => {
            if res.is_err() {
                return;
            }
            // Client finished cleanly (half-close). For plain HTTP the upstream may still
            // compute and send the full response; for CONNECT cap the half-close drain.
            match mode {
                RelayMode::PlainHttp => {
                    let _ = (&mut u2c).await;
                }
                RelayMode::Connect => {
                    let _ = tokio::time::timeout(CONNECT_HALF_CLOSE_LINGER, &mut u2c).await;
                }
            }
        }
        res = &mut u2c => {
            if res.is_err() {
                return;
            }
            // Upstream closed cleanly: avoid pinning the permit for 300s if a keep-alive client
            // leaves its send half open.
            let linger = match mode {
                RelayMode::PlainHttp => HTTP_CLIENT_LINGER_AFTER_UPSTREAM_EOF,
                RelayMode::Connect => CONNECT_HALF_CLOSE_LINGER,
            };
            let _ = tokio::time::timeout(linger, &mut c2u).await;
        }
    }
}

async fn handle_client(mut client: TcpStream, expected_creds: &[u8], allow_loopback: bool) {
    let _ = client.set_nodelay(true);
    let (raw_buf, header_end) = match read_request_head(&mut client).await {
        Ok(v) => v,
        Err(431) => {
            let _ = write_http_error(
                &mut client,
                431,
                "Request Header Fields Too Large",
                "Request header block exceeded 16 KiB limit.",
            )
            .await;
            return;
        }
        Err(408) => {
            let _ = write_http_error(
                &mut client,
                408,
                "Request Timeout",
                "Timed out reading proxy request headers.",
            )
            .await;
            return;
        }
        Err(_) => return,
    };

    let head_str = match std::str::from_utf8(&raw_buf[..header_end - 4]) {
        Ok(s) => s,
        Err(_) => {
            let _ =
                write_http_error(&mut client, 400, "Bad Request", "Non-UTF-8 HTTP headers.").await;
            return;
        }
    };

    let mut lines = head_str.split("\r\n");
    let Some(req_line) = lines.next() else {
        let _ = write_http_error(&mut client, 400, "Bad Request", "Missing request line.").await;
        return;
    };
    if req_line.bytes().any(|b| b < 0x20 || b == 0x7f) {
        let _ = write_http_error(
            &mut client,
            400,
            "Bad Request",
            "Control characters in request line.",
        )
        .await;
        return;
    }
    let mut parts = req_line.split(' ');
    let (Some(method), Some(target), Some(version), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        let _ = write_http_error(&mut client, 400, "Bad Request", "Malformed request line.").await;
        return;
    };
    if !matches!(version, "HTTP/1.1" | "HTTP/1.0")
        || method.is_empty()
        || !method.bytes().all(|b| b.is_ascii_uppercase())
    {
        let _ = write_http_error(
            &mut client,
            400,
            "Bad Request",
            "Unsupported HTTP method or version.",
        )
        .await;
        return;
    }

    let mut headers: Vec<(String, String)> = Vec::new();
    for line in lines {
        let Some((name, val)) = line.split_once(':') else {
            let _ = write_http_error(&mut client, 400, "Bad Request", "Malformed header.").await;
            return;
        };
        // RFC 9112 §5.1: reject any whitespace before ':' or control characters in name/value.
        if name.is_empty() || name.bytes().any(|b| b <= 0x20 || b == 0x7f || b == b':') {
            let _ = write_http_error(&mut client, 400, "Bad Request", "Invalid header name.").await;
            return;
        }
        let clean_val = val.trim();
        if clean_val
            .bytes()
            .any(|b| (b < 0x20 && b != b'\t') || b == 0x7f)
        {
            let _ =
                write_http_error(&mut client, 400, "Bad Request", "Invalid header value.").await;
            return;
        }
        headers.push((name.to_string(), clean_val.to_string()));
    }

    if !verify_proxy_auth(&headers, expected_creds) {
        let _ = write_http_error(
            &mut client,
            407,
            "Proxy Authentication Required",
            "Valid Berth egress proxy credentials are required.",
        )
        .await;
        return;
    }

    let trailing = &raw_buf[header_end..];

    if method == "CONNECT" {
        let Some((host, port)) = parse_connect_authority(target) else {
            let _ = write_http_error(
                &mut client,
                400,
                "Bad Request",
                "CONNECT target must be host:port.",
            )
            .await;
            return;
        };
        let addrs = match resolve_and_validate_target(&host, port, allow_loopback).await {
            Ok(a) => a,
            Err((code, reason, msg)) => {
                debug!(host = %host, port, code, reason = %msg, "egress proxy rejected CONNECT");
                let _ = write_http_error(&mut client, code, reason, &msg).await;
                return;
            }
        };
        let mut upstream = match connect_validated_addrs(&addrs).await {
            Ok(s) => s,
            Err(e) => {
                let _ = write_http_error(
                    &mut client,
                    502,
                    "Bad Gateway",
                    &format!("Failed to connect upstream: {e}"),
                )
                .await;
                return;
            }
        };
        if client
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await
            .is_err()
        {
            return;
        }
        if !trailing.is_empty() && upstream.write_all(trailing).await.is_err() {
            return;
        }
        relay_bidirectional(client, upstream, RelayMode::Connect).await;
        return;
    }

    // Plain HTTP forward proxy request: validate framing to reject CL/TE smuggling.
    let mut cl_count = 0usize;
    let mut has_te = false;
    let mut hop_by_hop: HashSet<String> = [
        "connection",
        "proxy-connection",
        "proxy-authorization",
        "proxy-authenticate",
        "keep-alive",
        "te",
        "trailer",
        "upgrade",
        "host",
    ]
    .iter()
    .map(|s| (*s).to_string())
    .collect();

    for (name, val) in &headers {
        let lower = name.to_ascii_lowercase();
        if lower == "content-length" {
            if val.is_empty()
                || !val.bytes().all(|b| b.is_ascii_digit())
                || val.parse::<u64>().is_err()
            {
                let _ = write_http_error(
                    &mut client,
                    400,
                    "Bad Request",
                    "Invalid Content-Length header.",
                )
                .await;
                return;
            }
            cl_count += 1;
        } else if lower == "transfer-encoding" {
            has_te = true;
        } else if lower == "connection" || lower == "proxy-connection" {
            for token in val.split(',').map(|s| s.trim().to_ascii_lowercase()) {
                if !token.is_empty()
                    && !matches!(token.as_str(), "content-length" | "transfer-encoding")
                {
                    hop_by_hop.insert(token);
                }
            }
        }
    }
    if cl_count > 1 || (cl_count > 0 && has_te) {
        let _ = write_http_error(
            &mut client,
            400,
            "Bad Request",
            "Conflicting Content-Length / Transfer-Encoding headers.",
        )
        .await;
        return;
    }

    let parsed = match parse_http_absolute_uri(target) {
        Ok(p) => p,
        Err(msg) => {
            let _ = write_http_error(&mut client, 400, "Bad Request", msg).await;
            return;
        }
    };

    let addrs = match resolve_and_validate_target(&parsed.host, parsed.port, allow_loopback).await {
        Ok(a) => a,
        Err((code, reason, msg)) => {
            debug!(host = %parsed.host, port = parsed.port, code, reason = %msg, "egress proxy rejected HTTP");
            let _ = write_http_error(&mut client, code, reason, &msg).await;
            return;
        }
    };

    let mut upstream = match connect_validated_addrs(&addrs).await {
        Ok(s) => s,
        Err(e) => {
            let _ = write_http_error(
                &mut client,
                502,
                "Bad Gateway",
                &format!("Failed to connect upstream: {e}"),
            )
            .await;
            return;
        }
    };

    // Rewrite request line to origin-form, set authoritative Host, force Connection: close,
    // and strip Proxy-Authorization + hop-by-hop headers.
    let mut forwarded = Vec::with_capacity(header_end + trailing.len() + 64);
    forwarded.extend_from_slice(format!("{method} {} HTTP/1.1\r\n", parsed.origin_path).as_bytes());
    forwarded.extend_from_slice(format!("Host: {}\r\n", parsed.host_header).as_bytes());
    forwarded.extend_from_slice(b"Connection: close\r\n");
    for (name, val) in &headers {
        if hop_by_hop.contains(&name.to_ascii_lowercase()) {
            continue;
        }
        forwarded.extend_from_slice(name.as_bytes());
        forwarded.extend_from_slice(b": ");
        forwarded.extend_from_slice(val.as_bytes());
        forwarded.extend_from_slice(b"\r\n");
    }
    forwarded.extend_from_slice(b"\r\n");
    forwarded.extend_from_slice(trailing);

    if upstream.write_all(&forwarded).await.is_err() {
        return;
    }
    relay_bidirectional(client, upstream, RelayMode::PlainHttp).await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn auth_header(token: &str) -> String {
        let encoded = BASE64_STANDARD.encode(format!("{PROXY_USERNAME}:{token}"));
        format!("Proxy-Authorization: Basic {encoded}\r\n")
    }

    async fn send_raw_and_read(addr: SocketAddr, req: &[u8]) -> String {
        let mut s = TcpStream::connect(addr).await.unwrap();
        s.write_all(req).await.unwrap();
        let mut out = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(3), s.read_to_end(&mut out)).await;
        String::from_utf8_lossy(&out).to_string()
    }

    #[tokio::test]
    async fn proxy_enforces_auth_ports_and_ssrf_blocklist() {
        let token = "a".repeat(PROXY_TOKEN_BYTES * 2);
        let proxy = EgressProxyHandle::start_on(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            token.clone(),
        )
        .await
        .unwrap();
        let addr = proxy.bind_addr();

        // 1. Missing Proxy-Authorization -> 407
        let r = send_raw_and_read(
            addr,
            b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n",
        )
        .await;
        assert!(r.starts_with("HTTP/1.1 407"), "expected 407, got: {r}");

        // 2. Wrong token -> 407
        let bad_auth = auth_header(&"b".repeat(PROXY_TOKEN_BYTES * 2));
        let r = send_raw_and_read(
            addr,
            format!("CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n{bad_auth}\r\n")
                .as_bytes(),
        )
        .await;
        assert!(r.starts_with("HTTP/1.1 407"), "expected 407, got: {r}");

        let ok_auth = auth_header(&token);

        // 3. Disallowed ports (22, 25, 3306, 5432, 6379, 8080) -> 403
        for port in [22, 25, 53, 3306, 5432, 6379, 8080] {
            let r = send_raw_and_read(
                addr,
                format!("CONNECT 1.1.1.1:{port} HTTP/1.1\r\nHost: 1.1.1.1:{port}\r\n{ok_auth}\r\n")
                    .as_bytes(),
            )
            .await;
            assert!(
                r.starts_with("HTTP/1.1 403"),
                "expected 403 for port {port}, got: {r}"
            );
        }

        // 4. SSRF targets on ports 80 & 443 -> 403
        for target in [
            "127.0.0.1:80",
            "127.0.0.1:443",
            "169.254.169.254:80",
            "169.254.169.254:443",
            "10.0.0.1:443",
            "172.16.0.1:443",
            "192.168.1.1:443",
            "100.64.0.1:443",
            "0.0.0.0:80",
            "[::1]:443",
            "[::ffff:169.254.169.254]:80",
            "[fd00::1]:443",
            "[fe80::1]:443",
            "localhost:80",
            "meta.internal:80",
            "service.local:443",
            "0x7f000001:80",
            "2130706433:80",
        ] {
            let r = send_raw_and_read(
                addr,
                format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n{ok_auth}\r\n").as_bytes(),
            )
            .await;
            assert!(
                r.starts_with("HTTP/1.1 403"),
                "expected 403 SSRF block for {target}, got: {r}"
            );
        }

        // 5. Plain HTTP SSRF to IMDS -> 403
        let r = send_raw_and_read(
            addr,
            format!(
                "GET http://169.254.169.254/latest/meta-data/ HTTP/1.1\r\nHost: 169.254.169.254\r\n{ok_auth}\r\n"
            )
            .as_bytes(),
        )
        .await;
        assert!(
            r.starts_with("HTTP/1.1 403"),
            "expected 403 for IMDS HTTP, got: {r}"
        );
    }

    #[tokio::test]
    async fn proxy_forwards_http_and_connect_and_strips_proxy_auth() {
        // Spin up a local echo/HTTP upstream server on loopback for end-to-end relay verification.
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_addr = upstream.local_addr().unwrap();

        let server = tokio::spawn(async move {
            // Connection 1: plain HTTP POST -> echo received request back as response body
            let (mut s1, _) = upstream.accept().await.unwrap();
            let mut req1 = Vec::new();
            let mut tmp = [0u8; 4096];
            loop {
                let n = s1.read(&mut tmp).await.unwrap();
                if n == 0 {
                    break;
                }
                req1.extend_from_slice(&tmp[..n]);
                if let Some(end) = find_header_end(&req1) {
                    if req1.len() >= end + 11 {
                        break;
                    }
                }
            }
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                req1.len()
            );
            s1.write_all(resp.as_bytes()).await.unwrap();
            s1.write_all(&req1).await.unwrap();
            let _ = s1.shutdown().await;

            // Connection 2: CONNECT tunnel -> echo payload back
            let (mut s2, _) = upstream.accept().await.unwrap();
            let mut buf = [0u8; 64];
            let n = s2.read(&mut buf).await.unwrap();
            s2.write_all(&buf[..n]).await.unwrap();
            let _ = s2.shutdown().await;
        });

        let token = "c".repeat(PROXY_TOKEN_BYTES * 2);
        let proxy = EgressProxyHandle::start_for_test(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            token.clone(),
            true,
        )
        .await
        .unwrap();
        let ok_auth = auth_header(&token);

        // 1. Plain HTTP POST with body in the same TCP write: verifies rewrite + Proxy-Authorization stripped!
        let http_req = format!(
            "POST http://127.0.0.1:{}/v1/chat?k=1 HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n{ok_auth}X-Custom: ok\r\nContent-Length: 11\r\n\r\nhello-world",
            up_addr.port(),
            up_addr.port()
        );
        let resp = send_raw_and_read(proxy.bind_addr(), http_req.as_bytes()).await;
        assert!(
            resp.starts_with("HTTP/1.1 200 OK"),
            "unexpected response: {resp}"
        );
        assert!(
            resp.contains("POST /v1/chat?k=1 HTTP/1.1"),
            "path not rewritten: {resp}"
        );
        assert!(
            resp.contains("X-Custom: ok"),
            "custom header missing: {resp}"
        );
        assert!(resp.contains("hello-world"), "body missing: {resp}");
        assert!(
            !resp.to_ascii_lowercase().contains("proxy-authorization"),
            "Proxy-Authorization leaked to upstream: {resp}"
        );
        assert!(
            !resp.contains(&token),
            "proxy token leaked to upstream: {resp}"
        );

        // 2. CONNECT tunnel
        let mut s = TcpStream::connect(proxy.bind_addr()).await.unwrap();
        let connect_req = format!(
            "CONNECT 127.0.0.1:{} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n{ok_auth}\r\n",
            up_addr.port(),
            up_addr.port()
        );
        s.write_all(connect_req.as_bytes()).await.unwrap();
        let mut head = [0u8; 64];
        let n = s.read(&mut head).await.unwrap();
        let status = std::str::from_utf8(&head[..n]).unwrap();
        assert!(status.starts_with("HTTP/1.1 200 Connection Established"));
        s.write_all(b"tls-hello").await.unwrap();
        let mut echoed = Vec::new();
        s.read_to_end(&mut echoed).await.unwrap();
        assert_eq!(&echoed, b"tls-hello");

        server.await.unwrap();
    }

    #[test]
    fn parse_berth_proxy_env_validates_gateway_and_token() {
        let gw = IpAddr::V4(Ipv4Addr::new(172, 24, 0, 1));
        let token = "0123456789abcdef0123456789abcdef0123456789abcdef";
        let env = vec![
            "PORT=8080".to_string(),
            format!("HTTP_PROXY=http://berth:{token}@172.24.0.1:41234"),
        ];
        let parsed = parse_berth_proxy_env(&env, gw).unwrap();
        assert_eq!(parsed.0, SocketAddr::new(gw, 41234));
        assert_eq!(parsed.1, token);

        // Wrong gateway IP must not match
        let wrong_gw = IpAddr::V4(Ipv4Addr::new(172, 25, 0, 1));
        assert!(parse_berth_proxy_env(&env, wrong_gw).is_none());
    }

    #[tokio::test]
    async fn proxy_rejects_header_smuggling_and_frees_keepalive_fast() {
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_addr = upstream.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut s1, _) = upstream.accept().await.unwrap();
            let mut buf = [0u8; 2048];
            let n = s1.read(&mut buf).await.unwrap();
            let req = String::from_utf8_lossy(&buf[..n]).to_string();
            // Upstream immediately replies and closes even if client stays open.
            let body = req;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            s1.write_all(resp.as_bytes()).await.unwrap();
            let _ = s1.shutdown().await;
        });

        let token = "d".repeat(PROXY_TOKEN_BYTES * 2);
        let proxy = EgressProxyHandle::start_for_test(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            token.clone(),
            true,
        )
        .await
        .unwrap();
        let ok_auth = auth_header(&token);

        // 1. Bare LF inside header value -> 400
        let bare_lf = format!(
            "GET http://127.0.0.1:{}/ HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n{ok_auth}X-Bad: a\nInjected: b\r\n\r\n",
            up_addr.port(),
            up_addr.port()
        );
        assert!(send_raw_and_read(proxy.bind_addr(), bare_lf.as_bytes())
            .await
            .starts_with("HTTP/1.1 400"));

        // 2. Whitespace before colon (RFC 9112 §5.1) -> 400
        let obs_ws = format!(
            "GET http://127.0.0.1:{}/ HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n{ok_auth}X-Space : bad\r\n\r\n",
            up_addr.port(),
            up_addr.port()
        );
        assert!(send_raw_and_read(proxy.bind_addr(), obs_ws.as_bytes())
            .await
            .starts_with("HTTP/1.1 400"));

        // 3. Comma-separated / non-numeric Content-Length -> 400
        let bad_cl = format!(
            "POST http://127.0.0.1:{}/ HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n{ok_auth}Content-Length: 5, 10\r\n\r\nhello",
            up_addr.port(),
            up_addr.port()
        );
        assert!(send_raw_and_read(proxy.bind_addr(), bad_cl.as_bytes())
            .await
            .starts_with("HTTP/1.1 400"));

        // 3b. Multi-byte UTF-8 request target slicing across byte index 7 must return 400 without panicking
        for utf8_target in ["你好你", "aaaaaaé"] {
            let utf8_req =
                format!("GET {utf8_target} HTTP/1.1\r\nHost: example.com\r\n{ok_auth}\r\n");
            assert!(
                send_raw_and_read(proxy.bind_addr(), utf8_req.as_bytes())
                    .await
                    .starts_with("HTTP/1.1 400"),
                "multi-byte UTF-8 target '{utf8_target}' should cleanly return 400"
            );
        }

        // 4. Connection: content-length must NOT strip Content-Length from forwarded request,
        //    and client keeping write-half open after upstream EOF must still finish promptly.
        let mut client = TcpStream::connect(proxy.bind_addr()).await.unwrap();
        let cl_protect = format!(
            "POST http://127.0.0.1:{}/ok HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n{ok_auth}Connection: content-length, x-drop\r\nX-Drop: gone\r\nContent-Length: 5\r\n\r\nhello",
            up_addr.port(),
            up_addr.port()
        );
        client.write_all(cl_protect.as_bytes()).await.unwrap();
        // Deliberately do NOT shutdown client write half; read response to EOF within 4s.
        let mut resp_bytes = Vec::new();
        tokio::time::timeout(Duration::from_secs(4), client.read_to_end(&mut resp_bytes))
            .await
            .expect("proxy hung on half-open keep-alive client")
            .unwrap();
        let resp = String::from_utf8_lossy(&resp_bytes);
        assert!(resp.starts_with("HTTP/1.1 200 OK"), "resp={resp}");
        assert!(
            resp.contains("Content-Length: 5"),
            "Content-Length was stripped via Connection header: {resp}"
        );
        assert!(
            !resp.to_ascii_lowercase().contains("x-drop"),
            "hop-by-hop X-Drop should be stripped: {resp}"
        );

        server.await.unwrap();
    }
}
