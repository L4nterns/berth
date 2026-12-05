use crate::db::{PortAppBinding, Store};
use crate::hub::NodeHub;
use crate::state::{BroadcastEvent, EventScope, PortBindState, PortListenerRegistry};
use berth_common::{read_datagram, write_datagram, AppProtocol, LiveEvent, TunnelStream};
use std::collections::HashMap;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock as StdRwLock};
use std::time::{Duration, Instant};
use tokio::io::split;
use tokio::net::UdpSocket;
use tokio::sync::mpsc::error::TrySendError;
use tokio::sync::{broadcast, mpsc, watch, Mutex};
use tokio::task::{JoinHandle, JoinSet};
use tracing::{debug, info, warn};

const MAX_UDP_SESSIONS: usize = 64;
const SESSION_QUEUE: usize = 64;
const SESSION_IDLE: Duration = Duration::from_secs(60);

fn bind_dual_stack_udp(port: u16) -> std::io::Result<UdpSocket> {
    let try_v6 = (|| -> std::io::Result<std::net::UdpSocket> {
        let sock = socket2::Socket::new(
            socket2::Domain::IPV6,
            socket2::Type::DGRAM,
            Some(socket2::Protocol::UDP),
        )?;
        sock.set_only_v6(false)?;
        let addr: SocketAddr = (Ipv6Addr::UNSPECIFIED, port).into();
        sock.bind(&addr.into())?;
        sock.set_nonblocking(true)?;
        Ok(sock.into())
    })();
    match try_v6 {
        Ok(std_sock) => UdpSocket::from_std(std_sock),
        Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => Err(e),
        Err(_) => {
            let sock = socket2::Socket::new(
                socket2::Domain::IPV4,
                socket2::Type::DGRAM,
                Some(socket2::Protocol::UDP),
            )?;
            let addr: SocketAddr = (Ipv4Addr::UNSPECIFIED, port).into();
            sock.bind(&addr.into())?;
            sock.set_nonblocking(true)?;
            UdpSocket::from_std(sock.into())
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
struct UdpTarget {
    node_id: String,
    app_name: String,
    container_port: u16,
}

#[derive(Clone, Default)]
pub struct UdpGateway {
    listeners: Arc<Mutex<HashMap<u16, ListenerEntry>>>,
}

struct ListenerEntry {
    target: Arc<StdRwLock<UdpTarget>>,
    session_epoch: watch::Sender<u64>,
    stop_tx: watch::Sender<bool>,
    task: JoinHandle<()>,
}

impl UdpGateway {
    pub async fn run(
        store: Store,
        hub: NodeHub,
        registry: PortListenerRegistry,
        mut notify_rx: watch::Receiver<u64>,
        events_tx: broadcast::Sender<BroadcastEvent>,
        mut shutdown: watch::Receiver<bool>,
    ) {
        let gateway = Self::default();
        let mut interval = tokio::time::interval(Duration::from_secs(10));
        loop {
            if *shutdown.borrow_and_update() {
                break;
            }
            let _ = notify_rx.borrow_and_update();
            gateway.reconcile(&store, &hub, &registry, &events_tx).await;
            if *shutdown.borrow_and_update() {
                break;
            }
            tokio::select! {
                _ = shutdown.changed() => break,
                res = notify_rx.changed() => {
                    if res.is_err() {
                        break;
                    }
                }
                _ = interval.tick() => {}
            }
        }
        gateway.stop_all().await;
    }

    async fn stop_all(&self) {
        let drained: Vec<ListenerEntry> = {
            let mut listeners = self.listeners.lock().await;
            listeners.drain().map(|(_, v)| v).collect()
        };
        for entry in drained {
            let _ = entry.stop_tx.send(true);
            let _ = tokio::time::timeout(Duration::from_secs(2), entry.task).await;
        }
    }

    async fn reconcile(
        &self,
        store: &Store,
        hub: &NodeHub,
        registry: &PortListenerRegistry,
        events_tx: &broadcast::Sender<BroadcastEvent>,
    ) {
        let desired = match store.list_port_apps() {
            Ok(items) => items,
            Err(e) => {
                warn!(error = %e, "udp gateway: failed to read port apps");
                return;
            }
        };
        let desired_map: HashMap<u16, PortAppBinding> = desired
            .into_iter()
            .filter(|b| b.protocol == AppProtocol::Udp)
            .map(|b| (b.public_port, b))
            .collect();

        let mut listeners = self.listeners.lock().await;
        let to_remove: Vec<u16> = listeners
            .iter()
            .filter(|(&port, entry)| !desired_map.contains_key(&port) || entry.task.is_finished())
            .map(|(&port, _)| port)
            .collect();
        for port in to_remove {
            if let Some(entry) = listeners.remove(&port) {
                let _ = entry.stop_tx.send(true);
                let _ = tokio::time::timeout(Duration::from_secs(2), entry.task).await;
                info!(port, "udp gateway listener removed");
            }
        }

        let mut statuses = Vec::with_capacity(desired_map.len());
        for (port, binding) in desired_map {
            let next_target = UdpTarget {
                node_id: binding.node_id.clone(),
                app_name: binding.app_name.clone(),
                container_port: binding.container_port,
            };
            if let Some(entry) = listeners.get(&port) {
                let changed = {
                    let mut guard = entry.target.write().unwrap();
                    if *guard != next_target {
                        *guard = next_target;
                        true
                    } else {
                        false
                    }
                };
                if changed {
                    let next_epoch = entry.session_epoch.borrow().wrapping_add(1);
                    let _ = entry.session_epoch.send(next_epoch);
                    info!(port, container_port = binding.container_port, app = %binding.app_name, "udp gateway hot-switched target");
                }
                statuses.push(PortBindState {
                    port,
                    bound: true,
                    error: None,
                });
                continue;
            }

            let socket = match bind_dual_stack_udp(port) {
                Ok(socket) => Arc::new(socket),
                Err(e) => {
                    warn!(port, error = %e, "udp gateway failed to bind port");
                    statuses.push(PortBindState {
                        port,
                        bound: false,
                        error: Some(e.to_string()),
                    });
                    continue;
                }
            };
            info!(port, container_port = binding.container_port, app = %binding.app_name, "udp gateway listening");
            let target = Arc::new(StdRwLock::new(next_target));
            let sessions = Arc::new(Mutex::new(HashMap::new()));
            let (stop_tx, stop_rx) = watch::channel(false);
            let (epoch_tx, epoch_rx) = watch::channel(0u64);
            let task = tokio::spawn(listener_loop(
                socket,
                sessions,
                target.clone(),
                hub.clone(),
                stop_rx,
                epoch_rx,
            ));
            statuses.push(PortBindState {
                port,
                bound: true,
                error: None,
            });
            listeners.insert(
                port,
                ListenerEntry {
                    target,
                    session_epoch: epoch_tx,
                    stop_tx,
                    task,
                },
            );
        }
        if registry.set_transport_statuses(true, statuses) {
            let _ = events_tx.send(BroadcastEvent {
                event: LiveEvent::GatewayUpdated,
                scope: EventScope::AdminOnly,
            });
        }
    }
}

async fn listener_loop(
    socket: Arc<UdpSocket>,
    sessions: Arc<Mutex<HashMap<SocketAddr, mpsc::Sender<Vec<u8>>>>>,
    target: Arc<StdRwLock<UdpTarget>>,
    hub: NodeHub,
    mut stop_rx: watch::Receiver<bool>,
    mut epoch_rx: watch::Receiver<u64>,
) {
    let mut buf = vec![0u8; 65_535];
    let mut session_tasks: JoinSet<()> = JoinSet::new();
    loop {
        while session_tasks.try_join_next().is_some() {}
        let (len, peer) = tokio::select! {
            _ = stop_rx.changed() => break,
            _ = epoch_rx.changed() => {
                sessions.lock().await.clear();
                continue;
            }
            recv = socket.recv_from(&mut buf) => match recv {
                Ok(pair) => pair,
                Err(e) => {
                    warn!(error = %e, "udp gateway receive failed");
                    continue;
                }
            },
        };
        let mut packet = buf[..len].to_vec();

        // If a hot-switch occurred concurrently with `recv_from`, advance `epoch_rx` and clear
        // stale sessions before looking up `peer` so we neither forward to a dying target nor
        // wipe a freshly created post-switch session on the next loop iteration.
        if epoch_rx.has_changed().unwrap_or(false) {
            let _ = epoch_rx.borrow_and_update();
            sessions.lock().await.clear();
        }

        let existing = {
            let guard = sessions.lock().await;
            guard.get(&peer).cloned()
        };
        if let Some(tx) = existing {
            match tx.try_send(packet) {
                Ok(()) | Err(TrySendError::Full(_)) => continue,
                Err(TrySendError::Closed(returned)) => {
                    let mut guard = sessions.lock().await;
                    if guard
                        .get(&peer)
                        .is_some_and(|current| current.same_channel(&tx))
                    {
                        guard.remove(&peer);
                    }
                    packet = returned;
                }
            }
        }

        let at_limit = {
            let guard = sessions.lock().await;
            guard.len() >= MAX_UDP_SESSIONS
        };
        if at_limit {
            debug!("udp gateway session limit reached; dropping packet");
            continue;
        }

        // Advance listener's own `stop_rx` and `epoch_rx` BEFORE cloning and reading `target`
        // so any hot-switch already applied is reflected here and won't trigger a redundant
        // `sessions.clear()` on the next loop iteration, while any subsequent switch tears
        // down this new session cleanly.
        if *stop_rx.borrow_and_update() {
            break;
        }
        if epoch_rx.has_changed().unwrap_or(false) {
            let _ = epoch_rx.borrow_and_update();
            sessions.lock().await.clear();
        }
        let sess_stop = stop_rx.clone();
        let sess_epoch = epoch_rx.clone();
        let cur = target.read().unwrap().clone();

        let tunnel_res = tokio::select! {
            _ = stop_rx.changed() => break,
            res = hub.open_udp_tunnel_stream(&cur.node_id, &cur.app_name, cur.container_port) => res,
        };
        let tunnel = match tunnel_res {
            Ok(tunnel) => tunnel,
            Err(e) => {
                debug!(app = %cur.app_name, peer = %peer, error = %e, "udp tunnel unavailable");
                continue;
            }
        };
        if epoch_rx.has_changed().unwrap_or(false) {
            let _ = epoch_rx.borrow_and_update();
            sessions.lock().await.clear();
            drop(tunnel);
            continue;
        }
        let (tx, rx) = mpsc::channel::<Vec<u8>>(SESSION_QUEUE);
        let session_tx = tx.clone();
        let raced_tx = {
            let mut guard = sessions.lock().await;
            if guard.len() >= MAX_UDP_SESSIONS {
                continue;
            }
            match guard.entry(peer) {
                std::collections::hash_map::Entry::Vacant(slot) => {
                    slot.insert(tx);
                    None
                }
                std::collections::hash_map::Entry::Occupied(entry) => Some(entry.get().clone()),
            }
        };
        if let Some(existing_tx) = raced_tx {
            let _ = existing_tx.try_send(packet);
            continue;
        }
        if session_tx.try_send(packet).is_err() {
            let mut guard = sessions.lock().await;
            if guard
                .get(&peer)
                .is_some_and(|current| current.same_channel(&session_tx))
            {
                guard.remove(&peer);
            }
            continue;
        }
        session_tasks.spawn(session_loop(UdpSession {
            socket: socket.clone(),
            peer,
            rx,
            tunnel,
            session_tx,
            sessions: sessions.clone(),
            stop_rx: sess_stop,
            epoch_rx: sess_epoch,
        }));
    }
    // Abort and reap all session tasks before returning so every `Arc<UdpSocket>` clone is
    // dropped and the UDP port is released immediately without EADDRINUSE races.
    session_tasks.abort_all();
    while session_tasks.join_next().await.is_some() {}
}

struct UdpSession {
    socket: Arc<UdpSocket>,
    peer: SocketAddr,
    rx: mpsc::Receiver<Vec<u8>>,
    tunnel: TunnelStream,
    session_tx: mpsc::Sender<Vec<u8>>,
    sessions: Arc<Mutex<HashMap<SocketAddr, mpsc::Sender<Vec<u8>>>>>,
    stop_rx: watch::Receiver<bool>,
    epoch_rx: watch::Receiver<u64>,
}

/// Runs bidirectional UDP datagram forwarding as structured inline futures inside a single
/// non-looping `tokio::select!`. Neither direction cancels the other while alive (preserving
/// multi-frame `read_datagram` framing), and aborting `session_loop` via `JoinSet::abort_all()`
/// synchronously drops both tunnel halves and `Arc<UdpSocket>` with zero detached subtasks.
async fn session_loop(mut sess: UdpSession) {
    let (mut tunnel_rx, mut tunnel_tx) = split(sess.tunnel);
    let started = Instant::now();
    let last_activity_ms = AtomicU64::new(0);

    let to_tunnel = async {
        while let Some(packet) = sess.rx.recv().await {
            if write_datagram(&mut tunnel_tx, &packet).await.is_err() {
                break;
            }
            last_activity_ms.store(started.elapsed().as_millis() as u64, Ordering::Relaxed);
        }
    };

    let from_tunnel = async {
        let mut buf = Vec::new();
        while let Ok(Some(n)) = read_datagram(&mut tunnel_rx, &mut buf).await {
            if sess.socket.send_to(&buf[..n], sess.peer).await.is_err() {
                break;
            }
            last_activity_ms.store(started.elapsed().as_millis() as u64, Ordering::Relaxed);
        }
    };

    let idle_watchdog = async {
        let mut tick = tokio::time::interval(Duration::from_secs(5));
        loop {
            tick.tick().await;
            let now_ms = started.elapsed().as_millis() as u64;
            let last_ms = last_activity_ms.load(Ordering::Relaxed);
            if now_ms.saturating_sub(last_ms) >= SESSION_IDLE.as_millis() as u64 {
                break;
            }
        }
    };

    tokio::select! {
        _ = sess.stop_rx.changed() => {}
        _ = sess.epoch_rx.changed() => {}
        _ = idle_watchdog => {}
        _ = to_tunnel => {}
        _ = from_tunnel => {}
    }

    let mut guard = sess.sessions.lock().await;
    if guard
        .get(&sess.peer)
        .is_some_and(|current| current.same_channel(&sess.session_tx))
    {
        guard.remove(&sess.peer);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::MasterKey;
    use crate::db::{AppDbRecord, AppRouteDbRecord};
    use berth_common::{HealthMode, RouteKind, TunnelMux};

    #[tokio::test]
    async fn udp_gateway_routes_large_multiframe_datagrams_hot_switches_and_releases_port() {
        let store = Store::open_in_memory(MasterKey::from_bytes([41u8; 32])).unwrap();
        let admin = store.ensure_test_admin();
        let (node, _) = store.create_node("udp-node", "test").unwrap();
        let now = crate::db::now_iso();

        let probe = UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
        let public_port = probe.local_addr().unwrap().port();
        drop(probe);

        store
            .upsert_app(&AppDbRecord {
                id: "udp-app-id".into(),
                name: "udp-echo".into(),
                owner_user_id: admin.id.clone(),
                agent_key_id: None,
                deployed_by: "admin".into(),
                node_id: node.id.clone(),
                status: "running".into(),
                active_release: None,
                previous_release: None,
                port: 9999,
                health_mode: HealthMode::None,
                health_path: String::new(),
                health_timeout: 45,
                memory_mb: 64,
                cpus: 0.2,
                pids_limit: 64,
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
                id: "udp-route-id".into(),
                app_id: "udp-app-id".into(),
                kind: RouteKind::Port,
                protocol: AppProtocol::Udp,
                domain: None,
                public_port,
                container_port: 9999,
                created_at: now.clone(),
            })
            .unwrap();

        let (hub_mux, mut hub_out) = TunnelMux::new(true);
        let (node_mux, mut node_out) = TunnelMux::new(false);
        let hub = NodeHub::new();
        hub.register_tunnel(node.id.clone(), hub_mux.clone()).await;

        let active_node_streams = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let active_for_pump = active_node_streams.clone();
        let node_for_pump = node_mux.clone();
        let pump_hub_to_node = tokio::spawn(async move {
            while let Some(frame) = hub_out.recv().await {
                if let Some((target, mut stream)) = node_for_pump.handle_frame(&frame) {
                    let active = active_for_pump.clone();
                    active.fetch_add(1, Ordering::SeqCst);
                    tokio::spawn(async move {
                        let mut buf = Vec::new();
                        let tag = if target.ends_with(":9998") {
                            b"v2:"
                        } else {
                            b"v1:"
                        };
                        while let Ok(Some(n)) = read_datagram(&mut stream, &mut buf).await {
                            let mut reply = Vec::with_capacity(3 + n);
                            reply.extend_from_slice(tag);
                            reply.extend_from_slice(&buf[..n]);
                            if write_datagram(&mut stream, &reply).await.is_err() {
                                break;
                            }
                        }
                        active.fetch_sub(1, Ordering::SeqCst);
                    });
                }
            }
        });
        let hub_for_pump = hub_mux.clone();
        let pump_node_to_hub = tokio::spawn(async move {
            while let Some(frame) = node_out.recv().await {
                let _ = hub_for_pump.handle_frame(&frame);
            }
        });

        let registry = PortListenerRegistry::default();
        let (events_tx, _) = broadcast::channel(16);
        let gateway = UdpGateway::default();
        gateway.reconcile(&store, &hub, &registry, &events_tx).await;
        assert_eq!(
            registry
                .snapshot()
                .get(&(public_port, true))
                .map(|s| s.bound),
            Some(true)
        );

        // Send a multi-frame (>16 KiB) datagram concurrently with another packet to verify
        // framing stays intact (no cancellation corruption in `read_datagram`).
        let c1 = UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
        let c2 = UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
        let big_payload = vec![0x5Au8; 24_000];
        c1.send_to(&big_payload, ("127.0.0.1", public_port))
            .await
            .unwrap();
        c1.send_to(b"second", ("127.0.0.1", public_port))
            .await
            .unwrap();
        c2.send_to(b"two", ("127.0.0.1", public_port))
            .await
            .unwrap();

        let mut b1 = vec![0u8; 32_768];
        let mut received_big = false;
        let mut received_second = false;
        for _ in 0..2 {
            let n = tokio::time::timeout(Duration::from_secs(3), c1.recv(&mut b1))
                .await
                .unwrap()
                .unwrap();
            if n == 3 + big_payload.len() {
                assert_eq!(&b1[..3], b"v1:");
                assert_eq!(&b1[3..n], big_payload.as_slice());
                received_big = true;
            } else {
                assert_eq!(&b1[..n], b"v1:second");
                received_second = true;
            }
        }
        assert!(received_big && received_second);

        let mut b2 = [0u8; 32];
        let n2 = tokio::time::timeout(Duration::from_secs(3), c2.recv(&mut b2))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&b2[..n2], b"v1:two");

        // Hot-switch target container port -> new packet immediately reaches :9998!
        store
            .replace_app_routes(
                "udp-app-id",
                &[AppRouteDbRecord {
                    id: "udp-route-id-2".into(),
                    app_id: "udp-app-id".into(),
                    kind: RouteKind::Port,
                    protocol: AppProtocol::Udp,
                    domain: None,
                    public_port,
                    container_port: 9998,
                    created_at: now,
                }],
            )
            .unwrap();
        gateway.reconcile(&store, &hub, &registry, &events_tx).await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        c2.send_to(b"next", ("127.0.0.1", public_port))
            .await
            .unwrap();
        let n3 = tokio::time::timeout(Duration::from_secs(3), c2.recv(&mut b2))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&b2[..n3], b"v2:next");

        // Stop app -> reconcile terminates listener & session tasks synchronously, freeing the
        // UDP port AND dropping active TunnelStreams (so remote node sees RST/EOF immediately)
        // WITHOUT needing `hub.kick`.
        let mut stopped = store.get_app_by_name("udp-echo").unwrap().unwrap();
        stopped.status = "stopped".into();
        store.upsert_app(&stopped).unwrap();
        gateway.reconcile(&store, &hub, &registry, &events_tx).await;
        assert!(registry.snapshot().is_empty());
        assert!(
            bind_dual_stack_udp(public_port).is_ok(),
            "UDP port should be immediately free after stop"
        );
        let drained = tokio::time::timeout(Duration::from_secs(2), async {
            while active_node_streams.load(Ordering::SeqCst) > 0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await;
        assert!(
            drained.is_ok(),
            "active UDP tunnel streams must close immediately on listener stop without leaked subtasks"
        );

        hub.kick(&node.id).await;
        pump_hub_to_node.abort();
        pump_node_to_hub.abort();
    }

    #[tokio::test]
    async fn udp_gateway_exits_promptly_when_shutdown_presignaled() {
        let store = Store::open_in_memory(MasterKey::from_bytes([79u8; 32])).unwrap();
        let hub = NodeHub::default();
        let registry = PortListenerRegistry::default();
        let (_notify_tx, notify_rx) = watch::channel(0u64);
        let (events_tx, _) = broadcast::channel(8);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        shutdown_tx.send(true).unwrap();

        tokio::time::timeout(
            Duration::from_secs(2),
            UdpGateway::run(store, hub, registry, notify_rx, events_tx, shutdown_rx),
        )
        .await
        .expect("UdpGateway::run must exit immediately on pre-signaled shutdown");
    }
}
