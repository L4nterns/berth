use crate::hub::NodeHub;
use crate::state::DomainRouteCache;
use axum::body::Body;
use axum::extract::{ConnectInfo, FromRequestParts, State};
use axum::http::header::{self, HeaderName, HeaderValue};
use axum::http::request::Parts;
use axum::http::{Request, Response, StatusCode, Uri};
use axum::Router;
use berth_common::TrustedProxies;
use hyper_util::rt::TokioIo;
use std::collections::HashSet;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::watch;
use tracing::{debug, warn};

const HOP_BY_HOP: &[&str] = &[
    "connection",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "keep-alive",
    "proxy-connection",
];

fn is_hop_by_hop(name: &HeaderName) -> bool {
    HOP_BY_HOP.contains(&name.as_str())
}

#[derive(Clone)]
struct GatewayState {
    routes: DomainRouteCache,
    hub: NodeHub,
    trusted_proxies: TrustedProxies,
    upstream_timeout: Duration,
}

fn extract_host(req: &Request<Body>) -> Option<String> {
    let mut hosts = req.headers().get_all(header::HOST).iter();
    let raw = match hosts.next() {
        Some(value) => value.to_str().ok()?,
        None => req.uri().authority()?.as_str(),
    };
    if hosts.next().is_some() || raw.contains('@') {
        return None;
    }
    let authority = raw.parse::<axum::http::uri::Authority>().ok()?;
    let host = authority.host();
    if raw.len() != host.len() && authority.port_u16().is_none() {
        return None;
    }
    let host = host.strip_suffix('.').unwrap_or(host);
    if host.is_empty() || host.ends_with('.') {
        return None;
    }
    Some(host.to_ascii_lowercase())
}

fn is_upgrade_request(req: &Request<Body>) -> bool {
    req.headers()
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .any(|v| {
            v.split(',')
                .any(|tok| tok.trim().eq_ignore_ascii_case("upgrade"))
        })
        && req.headers().contains_key(header::UPGRADE)
}

/// End-to-end framing and trusted edge forwarding headers that a client MUST NOT be
/// able to delete by naming them in a `Connection` header.
fn is_protected_end_to_end_header(name: &HeaderName) -> bool {
    matches!(
        name.as_str(),
        "host"
            | "content-length"
            | "x-forwarded-for"
            | "x-real-ip"
            | "x-forwarded-proto"
            | "x-forwarded-host"
    )
}

fn connection_tokens(headers: &axum::http::HeaderMap) -> HashSet<HeaderName> {
    headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .filter_map(|token| HeaderName::from_bytes(token.trim().as_bytes()).ok())
        .filter(|name| !is_protected_end_to_end_header(name))
        .collect()
}

fn strip_hop_headers(headers: &mut axum::http::HeaderMap) {
    let tokens = connection_tokens(headers);
    for &name in HOP_BY_HOP {
        headers.remove(name);
    }
    for name in tokens {
        headers.remove(name);
    }
}

fn set_forwarded_headers(
    headers: &mut axum::http::HeaderMap,
    host: &str,
    peer: Option<SocketAddr>,
    trusted_proxies: &TrustedProxies,
) {
    if let Ok(value) = HeaderValue::from_str(host) {
        headers.insert("x-forwarded-host", value);
    }
    let trusted_edge = peer
        .map(|addr| trusted_proxies.is_trusted(addr.ip()))
        .unwrap_or(false);
    let proto = if trusted_edge {
        headers
            .get("x-forwarded-proto")
            .and_then(|value| value.to_str().ok())
            .filter(|value| *value == "http" || *value == "https")
            .unwrap_or("http")
            .to_string()
    } else {
        "http".to_string()
    };
    if let Ok(value) = HeaderValue::from_str(&proto) {
        headers.insert("x-forwarded-proto", value);
    }
    // Only expose the forwarding metadata rebuilt by this gateway.
    headers.remove("forwarded");
    if !trusted_edge {
        headers.remove("x-forwarded-port");
        headers.remove("x-real-ip");
        headers.remove("x-forwarded-for");
    }
    if let Some(peer) = peer {
        let ip_str = peer.ip().to_string();
        if !trusted_edge {
            if let Ok(value) = HeaderValue::from_str(&ip_str) {
                headers.insert("x-forwarded-for", value.clone());
                headers.insert("x-real-ip", value);
            }
        } else if !headers.contains_key("x-forwarded-for") {
            if let Ok(value) = HeaderValue::from_str(&ip_str) {
                headers.insert("x-forwarded-for", value);
            }
        }
    }
}

struct PeerAddr(Option<SocketAddr>);

impl<S> FromRequestParts<S> for PeerAddr
where
    S: Send + Sync,
{
    type Rejection = Infallible;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        Ok(Self(
            parts
                .extensions
                .get::<ConnectInfo<SocketAddr>>()
                .map(|ConnectInfo(addr)| *addr),
        ))
    }
}

async fn proxy_handler(
    State(state): State<GatewayState>,
    PeerAddr(peer): PeerAddr,
    mut req: Request<Body>,
) -> Response<Body> {
    let Some(host) = extract_host(&req) else {
        return text_response(StatusCode::BAD_REQUEST, "Missing Host header");
    };

    let Some(target) = state.routes.lookup(&host) else {
        return text_response(StatusCode::NOT_FOUND, "No app for this host");
    };
    if target.status != "running" {
        return text_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "Application is not running",
        );
    }

    let tunnel_stream = match state
        .hub
        .open_tunnel_stream(&target.node_id, &target.app_name, target.container_port)
        .await
    {
        Ok(stream) => stream,
        Err(e) => {
            warn!(app = %target.app_name, host = %host, error = %e, "gateway tunnel unavailable");
            return text_response(StatusCode::BAD_GATEWAY, "Server tunnel unavailable");
        }
    };

    let path_and_query = req
        .uri()
        .path_and_query()
        .map(|pq| pq.as_str())
        .unwrap_or("/");
    let origin_uri: Uri = match path_and_query.parse() {
        Ok(uri) => uri,
        Err(_) => return text_response(StatusCode::BAD_REQUEST, "Invalid request target"),
    };

    if is_upgrade_request(&req) {
        return handle_upgrade(
            req,
            tunnel_stream,
            origin_uri,
            target.app_name,
            host,
            peer,
            &state.trusted_proxies,
            state.upstream_timeout,
        )
        .await;
    }

    let handshake = hyper::client::conn::http1::Builder::new()
        .preserve_header_case(true)
        .title_case_headers(false)
        .handshake(TokioIo::new(tunnel_stream));
    let (mut sender, conn) = match tokio::time::timeout(Duration::from_secs(10), handshake).await {
        Ok(Ok(pair)) => pair,
        Ok(Err(e)) => {
            warn!(app = %target.app_name, host = %host, error = %e, "gateway http1 handshake failed");
            return text_response(StatusCode::BAD_GATEWAY, "Application upstream unavailable");
        }
        Err(_) => {
            warn!(app = %target.app_name, host = %host, "gateway http1 handshake timed out");
            return text_response(
                StatusCode::GATEWAY_TIMEOUT,
                "Application upstream timed out",
            );
        }
    };
    tokio::spawn(async move {
        if let Err(e) = conn.await {
            debug!(error = %e, "gateway tunnel http1 connection ended");
        }
    });

    strip_hop_headers(req.headers_mut());
    set_forwarded_headers(req.headers_mut(), &host, peer, &state.trusted_proxies);
    if !req.headers().contains_key(header::HOST) {
        if let Ok(val) = HeaderValue::from_str(&host) {
            req.headers_mut().insert(header::HOST, val);
        }
    }
    req.headers_mut()
        .insert(header::CONNECTION, HeaderValue::from_static("close"));
    *req.uri_mut() = origin_uri;

    match tokio::time::timeout(state.upstream_timeout, sender.send_request(req)).await {
        Ok(Ok(upstream_resp)) => {
            let (mut parts, body) = upstream_resp.into_parts();
            strip_hop_headers(&mut parts.headers);
            Response::from_parts(parts, Body::new(body))
        }
        Ok(Err(e)) => {
            warn!(app = %target.app_name, host = %host, error = %e, "gateway upstream error");
            text_response(StatusCode::BAD_GATEWAY, "Application upstream unavailable")
        }
        Err(_) => {
            warn!(app = %target.app_name, host = %host, "gateway upstream timed out");
            text_response(
                StatusCode::GATEWAY_TIMEOUT,
                "Application upstream timed out",
            )
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_upgrade(
    mut client_req: Request<Body>,
    tunnel_stream: berth_common::TunnelStream,
    origin_uri: Uri,
    app_name: String,
    host: String,
    peer: Option<SocketAddr>,
    trusted_proxies: &TrustedProxies,
    upstream_timeout: Duration,
) -> Response<Body> {
    let client_upgrade = hyper::upgrade::on(&mut client_req);

    let handshake = hyper::client::conn::http1::Builder::new()
        .preserve_header_case(true)
        .title_case_headers(false)
        .handshake(TokioIo::new(tunnel_stream));
    let (mut sender, conn) = match tokio::time::timeout(Duration::from_secs(10), handshake).await {
        Ok(Ok(pair)) => pair,
        Ok(Err(e)) => {
            warn!(app = %app_name, error = %e, "gateway upgrade handshake failed");
            return text_response(StatusCode::BAD_GATEWAY, "Application upstream unavailable");
        }
        Err(_) => {
            warn!(app = %app_name, "gateway upgrade handshake timed out");
            return text_response(
                StatusCode::GATEWAY_TIMEOUT,
                "Application upstream timed out",
            );
        }
    };
    tokio::spawn(async move {
        if let Err(e) = conn.with_upgrades().await {
            debug!(error = %e, "gateway upgraded tunnel http1 ended");
        }
    });

    let mut builder = Request::builder()
        .method(client_req.method())
        .uri(origin_uri);
    let connection_headers: HashSet<HeaderName> = connection_tokens(client_req.headers());
    for (name, val) in client_req.headers() {
        if is_hop_by_hop(name) && name != header::CONNECTION && name != header::UPGRADE {
            continue;
        }
        if connection_headers.contains(name) && name != header::UPGRADE {
            continue;
        }
        if name == header::CONTENT_LENGTH || name == header::TRANSFER_ENCODING {
            continue;
        }
        builder = builder.header(name, val);
    }
    let mut upstream_req = match builder.body(Body::empty()) {
        Ok(req) => req,
        Err(_) => return text_response(StatusCode::BAD_GATEWAY, "Failed to build upgrade request"),
    };
    if !upstream_req.headers().contains_key(header::HOST) {
        if let Ok(val) = HeaderValue::from_str(&host) {
            upstream_req.headers_mut().insert(header::HOST, val);
        }
    }
    set_forwarded_headers(upstream_req.headers_mut(), &host, peer, trusted_proxies);

    let mut upstream_resp =
        match tokio::time::timeout(upstream_timeout, sender.send_request(upstream_req)).await {
            Ok(Ok(resp)) => resp,
            Ok(Err(e)) => {
                warn!(app = %app_name, error = %e, "gateway upgrade request failed");
                return text_response(StatusCode::BAD_GATEWAY, "Application upstream unavailable");
            }
            Err(_) => {
                warn!(app = %app_name, "gateway upgrade request timed out");
                return text_response(
                    StatusCode::GATEWAY_TIMEOUT,
                    "Application upstream timed out",
                );
            }
        };

    if upstream_resp.status() != StatusCode::SWITCHING_PROTOCOLS {
        let (mut parts, body) = upstream_resp.into_parts();
        strip_hop_headers(&mut parts.headers);
        return Response::from_parts(parts, Body::new(body));
    }

    let upstream_upgrade = hyper::upgrade::on(&mut upstream_resp);
    let mut client_resp = Response::builder().status(StatusCode::SWITCHING_PROTOCOLS);
    for (name, val) in upstream_resp.headers() {
        client_resp = client_resp.header(name, val);
    }

    tokio::spawn(async move {
        match tokio::try_join!(client_upgrade, upstream_upgrade) {
            Ok((client_io, upstream_io)) => {
                let mut client_stream = TokioIo::new(client_io);
                let mut upstream_stream = TokioIo::new(upstream_io);
                if let Err(e) =
                    tokio::io::copy_bidirectional(&mut client_stream, &mut upstream_stream).await
                {
                    debug!(error = %e, "gateway upgraded tunnel closed");
                }
            }
            Err(e) => {
                warn!(error = %e, "gateway upgrade bridge failed");
            }
        }
    });

    client_resp.body(Body::empty()).unwrap()
}

fn text_response(status: StatusCode, message: &str) -> Response<Body> {
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .body(Body::from(message.to_string()))
        .unwrap()
}

pub fn build_gateway_router(
    routes: DomainRouteCache,
    hub: NodeHub,
    trusted_proxies: TrustedProxies,
    upstream_timeout: Duration,
) -> Router {
    let state = GatewayState {
        routes,
        hub,
        trusted_proxies,
        upstream_timeout,
    };
    Router::new().fallback(proxy_handler).with_state(state)
}

pub async fn serve_gateway_listener(
    listener: TcpListener,
    routes: DomainRouteCache,
    hub: NodeHub,
    trusted_proxies: TrustedProxies,
    upstream_timeout: Duration,
    mut shutdown: watch::Receiver<bool>,
) -> anyhow::Result<()> {
    let app = build_gateway_router(routes, hub, trusted_proxies, upstream_timeout);
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(async move {
        while !*shutdown.borrow_and_update() {
            if shutdown.changed().await.is_err() {
                break;
            }
        }
    })
    .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::MasterKey;
    use crate::db::{now_iso, AppDbRecord, AppRouteDbRecord, Store};
    use axum::routing::{get, post};
    use berth_common::{HealthMode, TunnelMux};
    use http_body_util::BodyExt;
    use std::sync::Arc;
    use tokio::net::TcpStream;
    use tower::ServiceExt;

    #[test]
    fn gateway_host_is_a_single_unambiguous_authority() {
        for (values, expected) in [
            (vec!["App.example.com.:8443"], Some("app.example.com")),
            (vec!["app.example.com", "other.example.com"], None),
            (vec!["user@app.example.com"], None),
            (vec!["app.example.com:broken"], None),
            (vec!["app.example.com.."], None),
        ] {
            let mut req = Request::builder();
            for value in values {
                req = req.header(header::HOST, value);
            }
            assert_eq!(
                extract_host(&req.body(Body::empty()).unwrap()).as_deref(),
                expected
            );
        }
    }

    fn seed_app(store: &Store, node_id: &str, name: &str, domain: &str, status: &str) {
        let now = now_iso();
        store
            .upsert_app(&AppDbRecord {
                id: format!("app-{name}"),
                name: name.into(),
                agent_key_id: None,
                deployed_by: "admin".into(),
                node_id: node_id.into(),
                status: status.into(),
                active_release: None,
                previous_release: None,
                port: 8080,
                health_mode: HealthMode::Http,
                health_path: "/".into(),
                health_timeout: 30,
                memory_mb: 256,
                cpus: 0.5,
                pids_limit: 128,
                readonly_rootfs: true,
                egress_disabled: true,
                persistent_data: false,
                upstream_ip: None,
                created_at: now.clone(),
                updated_at: now.clone(),
            })
            .unwrap();
        store
            .create_route(&AppRouteDbRecord {
                id: format!("route-{name}"),
                app_id: format!("app-{name}"),
                domain: domain.into(),
                container_port: 8080,
                created_at: now,
            })
            .unwrap();
    }

    #[tokio::test]
    async fn gateway_proxies_http_over_reverse_tunnel_from_cache_and_strips_spoofed_headers() {
        let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream_listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(
                upstream_listener,
                Router::new()
                    .route("/hello", get(|| async { "from-reverse-tunnel" }))
                    .route(
                        "/headers",
                        get(|headers: axum::http::HeaderMap| async move {
                            let xff = headers
                                .get("x-forwarded-for")
                                .and_then(|v| v.to_str().ok())
                                .unwrap_or("");
                            let xri = headers
                                .get("x-real-ip")
                                .and_then(|v| v.to_str().ok())
                                .unwrap_or("");
                            format!("xff={xff};xri={xri}")
                        }),
                    )
                    .route("/echo", post(|body: String| async move { body })),
            )
            .await
            .unwrap();
        });

        let store = Store::open_in_memory(MasterKey::from_bytes([21u8; 32])).unwrap();
        let (node, _) = store.create_node("nat-node", "home").unwrap();
        seed_app(&store, &node.id, "demo", "app-demo.example.test", "running");
        seed_app(
            &store,
            &node.id,
            "stopped-app",
            "app-stopped.example.test",
            "stopped",
        );

        let cache = DomainRouteCache::default();
        cache.refresh(&store);
        let hub = NodeHub::new();
        let router = build_gateway_router(
            cache,
            hub.clone(),
            TrustedProxies::default(),
            Duration::from_secs(30),
        );

        let offline_resp = router
            .clone()
            .oneshot(
                Request::get("/hello")
                    .header(header::HOST, "app-demo.example.test")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(offline_resp.status(), StatusCode::BAD_GATEWAY);

        let (hub_mux, mut hub_out) = TunnelMux::new(true);
        let (node_mux, mut node_out) = TunnelMux::new(false);
        let _conn_id = hub.register_tunnel(node.id.clone(), hub_mux.clone()).await;

        let node_mux_rx = Arc::clone(&node_mux);
        tokio::spawn(async move {
            while let Some(frame) = hub_out.recv().await {
                if let Some((target_str, mut tstream)) = node_mux_rx.handle_frame(&frame) {
                    let target = upstream_addr;
                    tokio::spawn(async move {
                        if target_str == "tcp:demo:8080" {
                            if let Ok(mut tcp) = TcpStream::connect(target).await {
                                let _ = tokio::io::copy_bidirectional(&mut tstream, &mut tcp).await;
                            }
                        }
                    });
                }
            }
        });
        let hub_mux_rx = Arc::clone(&hub_mux);
        tokio::spawn(async move {
            while let Some(frame) = node_out.recv().await {
                let _ = hub_mux_rx.handle_frame(&frame);
            }
        });

        let hdr_resp = router
            .clone()
            .oneshot(
                Request::get("/headers")
                    .header(header::HOST, "app-demo.example.test.")
                    .header("x-forwarded-for", "1.2.3.4")
                    .header("x-real-ip", "1.2.3.4")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(hdr_resp.status(), StatusCode::OK);
        let hdr_bytes = hdr_resp.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(&hdr_bytes[..], b"xff=;xri=");

        let resp = router
            .clone()
            .oneshot(
                Request::get("/hello")
                    .header(header::HOST, "app-demo.example.test")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(&bytes[..], b"from-reverse-tunnel");

        let big = "a".repeat(700 * 1024);
        let post_resp = router
            .clone()
            .oneshot(
                Request::post("/echo")
                    .header(header::HOST, "app-demo.example.test")
                    .body(Body::from(big.clone()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(post_resp.status(), StatusCode::OK);
        let echoed = post_resp.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(echoed.len(), big.len());

        let stopped_resp = router
            .oneshot(
                Request::get("/hello")
                    .header(header::HOST, "app-stopped.example.test")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(stopped_resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    }

    #[test]
    fn multiple_connection_headers_detect_upgrade_and_strip_all_hop_tokens() {
        let mut req = Request::get("/ws")
            .header(header::CONNECTION, "keep-alive, x-hop-one")
            .header(header::CONNECTION, "x-hop-two, Upgrade")
            .header(header::UPGRADE, "websocket")
            .header("x-hop-one", "secret-1")
            .header("x-hop-two", "secret-2")
            .header("x-keep", "visible")
            .body(Body::empty())
            .unwrap();

        assert!(
            is_upgrade_request(&req),
            "upgrade token on second Connection header must be detected"
        );
        strip_hop_headers(req.headers_mut());
        assert!(!req.headers().contains_key(header::CONNECTION));
        assert!(!req.headers().contains_key(header::UPGRADE));
        assert!(
            !req.headers().contains_key("x-hop-one"),
            "hop header named in first Connection line must be stripped"
        );
        assert!(
            !req.headers().contains_key("x-hop-two"),
            "hop header named in second Connection line must be stripped"
        );
        assert_eq!(
            req.headers().get("x-keep").and_then(|v| v.to_str().ok()),
            Some("visible")
        );
    }

    #[test]
    fn connection_header_cannot_strip_protected_forwarded_or_framing_headers() {
        let mut req = Request::post("/api")
            .header(header::HOST, "app.example.test")
            .header(header::CONTENT_LENGTH, "5")
            .header(
                header::CONNECTION,
                "x-forwarded-for, x-real-ip, x-forwarded-proto, x-forwarded-host, host, content-length, x-hop-one",
            )
            .header("x-forwarded-for", "203.0.113.42")
            .header("x-real-ip", "203.0.113.42")
            .header("x-forwarded-proto", "https")
            .header("x-forwarded-host", "app.example.test")
            .header("x-hop-one", "strip-me")
            .body(Body::empty())
            .unwrap();

        strip_hop_headers(req.headers_mut());
        let trusted = TrustedProxies::parse_csv("127.0.0.1/32").unwrap();
        let peer: SocketAddr = "127.0.0.1:43210".parse().unwrap();
        set_forwarded_headers(req.headers_mut(), "app.example.test", Some(peer), &trusted);

        assert!(!req.headers().contains_key("x-hop-one"));
        assert_eq!(
            req.headers()
                .get(header::HOST)
                .and_then(|v| v.to_str().ok()),
            Some("app.example.test")
        );
        assert_eq!(
            req.headers()
                .get(header::CONTENT_LENGTH)
                .and_then(|v| v.to_str().ok()),
            Some("5")
        );
        assert_eq!(
            req.headers()
                .get("x-forwarded-for")
                .and_then(|v| v.to_str().ok()),
            Some("203.0.113.42")
        );
        assert_eq!(
            req.headers().get("x-real-ip").and_then(|v| v.to_str().ok()),
            Some("203.0.113.42")
        );
        assert_eq!(
            req.headers()
                .get("x-forwarded-proto")
                .and_then(|v| v.to_str().ok()),
            Some("https")
        );
        assert_eq!(
            req.headers()
                .get("x-forwarded-host")
                .and_then(|v| v.to_str().ok()),
            Some("app.example.test")
        );
    }

    #[tokio::test]
    async fn gateway_listener_exits_promptly_when_shutdown_presignaled() {
        let store = Store::open_in_memory(MasterKey::from_bytes([77u8; 32])).unwrap();
        let routes = DomainRouteCache::default();
        routes.refresh(&store);
        let hub = NodeHub::default();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        // Signal shutdown BEFORE entering serve_gateway_listener.
        shutdown_tx.send(true).unwrap();

        let res = tokio::time::timeout(
            Duration::from_secs(2),
            serve_gateway_listener(
                listener,
                routes,
                hub,
                TrustedProxies::default(),
                Duration::from_secs(30),
                shutdown_rx,
            ),
        )
        .await
        .expect("gateway listener must not hang when shutdown is already signaled");
        assert!(res.is_ok());
    }
}
