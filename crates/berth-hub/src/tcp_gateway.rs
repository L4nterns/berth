use crate::db::{PortAppBinding, Store};
use crate::hub::NodeHub;
use crate::state::{BroadcastEvent, EventScope, PortBindState, PortListenerRegistry};
use berth_common::{AppProtocol, LiveEvent};
use std::collections::HashMap;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, RwLock as StdRwLock};
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::{broadcast, watch, Mutex, Semaphore};
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};

const MAX_TCP_CONNECTIONS_PER_LISTENER: usize = 128;

fn bind_dual_stack_tcp(port: u16) -> std::io::Result<TcpListener> {
    let try_v6 = (|| -> std::io::Result<std::net::TcpListener> {
        let sock = socket2::Socket::new(
            socket2::Domain::IPV6,
            socket2::Type::STREAM,
            Some(socket2::Protocol::TCP),
        )?;
        sock.set_only_v6(false)?;
        #[cfg(unix)]
        sock.set_reuse_address(true)?;
        let addr: SocketAddr = (Ipv6Addr::UNSPECIFIED, port).into();
        sock.bind(&addr.into())?;
        sock.listen(128)?;
        sock.set_nonblocking(true)?;
        Ok(sock.into())
    })();
    match try_v6 {
        Ok(std_listener) => TcpListener::from_std(std_listener),
        Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => Err(e),
        Err(_) => {
            let sock = socket2::Socket::new(
                socket2::Domain::IPV4,
                socket2::Type::STREAM,
                Some(socket2::Protocol::TCP),
            )?;
            #[cfg(unix)]
            sock.set_reuse_address(true)?;
            let addr: SocketAddr = (Ipv4Addr::UNSPECIFIED, port).into();
            sock.bind(&addr.into())?;
            sock.listen(128)?;
            sock.set_nonblocking(true)?;
            TcpListener::from_std(sock.into())
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
struct TcpTarget {
    node_id: String,
    app_name: String,
    container_port: u16,
}

#[derive(Clone, Default)]
pub struct TcpGateway {
    listeners: Arc<Mutex<HashMap<u16, ListenerEntry>>>,
}

struct ListenerEntry {
    target: Arc<StdRwLock<TcpTarget>>,
    /// Incrementing this closes active client bridges on target change without rebinding the socket.
    bridge_epoch: watch::Sender<u64>,
    /// Signaling or dropping this stops the accept loop and all bridges.
    stop_tx: watch::Sender<bool>,
    task: JoinHandle<()>,
}

impl TcpGateway {
    pub async fn run(
        store: Store,
        hub: NodeHub,
        reserved_ports: Vec<u16>,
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
            // Mark notification version seen BEFORE reconciling so changes arriving mid-reconcile
            // always wake `notify_rx.changed()` on the next select.
            let _ = notify_rx.borrow_and_update();
            gateway
                .reconcile(&store, &hub, &reserved_ports, &registry, &events_tx)
                .await;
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
        reserved_ports: &[u16],
        registry: &PortListenerRegistry,
        events_tx: &broadcast::Sender<BroadcastEvent>,
    ) {
        let desired = match store.list_port_apps() {
            Ok(items) => items,
            Err(e) => {
                warn!(error = %e, "tcp gateway: failed to read port apps");
                return;
            }
        };
        let desired_map: HashMap<u16, PortAppBinding> = desired
            .into_iter()
            .filter(|b| matches!(b.protocol, AppProtocol::Http | AppProtocol::Tcp))
            .map(|b| (b.public_port, b))
            .collect();

        let mut listeners = self.listeners.lock().await;
        let to_remove: Vec<u16> = listeners
            .iter()
            .filter(|(&port, entry)| {
                reserved_ports.contains(&port)
                    || !desired_map.contains_key(&port)
                    || entry.task.is_finished()
            })
            .map(|(&port, _)| port)
            .collect();
        for port in to_remove {
            if let Some(entry) = listeners.remove(&port) {
                let _ = entry.stop_tx.send(true);
                let _ = tokio::time::timeout(Duration::from_secs(2), entry.task).await;
                info!(port, "tcp gateway listener removed");
            }
        }

        let mut statuses = Vec::with_capacity(desired_map.len());
        for (port, binding) in desired_map {
            if reserved_ports.contains(&port) {
                statuses.push(PortBindState {
                    port,
                    bound: false,
                    error: Some(format!("Port {port} is reserved by berth-hub")),
                });
                continue;
            }
            let next_target = TcpTarget {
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
                    let next_epoch = entry.bridge_epoch.borrow().wrapping_add(1);
                    let _ = entry.bridge_epoch.send(next_epoch);
                    info!(port, container_port = binding.container_port, app = %binding.app_name, "tcp gateway hot-switched target");
                }
                statuses.push(PortBindState {
                    port,
                    bound: true,
                    error: None,
                });
                continue;
            }

            let listener = match bind_dual_stack_tcp(port) {
                Ok(listener) => listener,
                Err(e) => {
                    warn!(port, error = %e, "tcp gateway failed to bind port");
                    statuses.push(PortBindState {
                        port,
                        bound: false,
                        error: Some(e.to_string()),
                    });
                    continue;
                }
            };
            info!(port, container_port = binding.container_port, app = %binding.app_name, "tcp gateway listening");
            let target = Arc::new(StdRwLock::new(next_target));
            let target_for_task = target.clone();
            let hub = hub.clone();
            let (stop_tx, mut stop_rx) = watch::channel(false);
            let (epoch_tx, epoch_rx) = watch::channel(0u64);
            let conn_slots = Arc::new(Semaphore::new(MAX_TCP_CONNECTIONS_PER_LISTENER));
            let task = tokio::spawn(async move {
                loop {
                    let (client, peer) = tokio::select! {
                        _ = stop_rx.changed() => break,
                        accepted = listener.accept() => match accepted {
                            Ok(pair) => pair,
                            Err(e) => {
                                warn!(port, error = %e, "tcp gateway transient accept error; retrying");
                                tokio::select! {
                                    _ = stop_rx.changed() => break,
                                    _ = tokio::time::sleep(Duration::from_millis(50)) => continue,
                                }
                            }
                        }
                    };
                    let Ok(permit) = conn_slots.clone().try_acquire_owned() else {
                        debug!(port, peer = %peer, "tcp gateway connection limit reached; rejecting");
                        continue;
                    };
                    let hub = hub.clone();
                    let mut conn_stop = stop_rx.clone();
                    if *conn_stop.borrow_and_update() {
                        break;
                    }
                    // Snapshot epoch BEFORE reading `target` so a concurrent hot-switch after this
                    // point always triggers `conn_epoch.changed()`, while new connections never see
                    // a stale previous-epoch notification.
                    let mut conn_epoch = epoch_rx.clone();
                    let _ = conn_epoch.borrow_and_update();
                    let cur = target_for_task.read().unwrap().clone();
                    tokio::spawn(async move {
                        let _permit = permit;
                        let tunnel_res = tokio::select! {
                            _ = conn_stop.changed() => return,
                            _ = conn_epoch.changed() => return,
                            res = hub.open_tunnel_stream(&cur.node_id, &cur.app_name, cur.container_port) => res,
                        };
                        let mut tunnel = match tunnel_res {
                            Ok(stream) => stream,
                            Err(e) => {
                                debug!(port, app = %cur.app_name, error = %e, "tcp gateway tunnel unavailable");
                                return;
                            }
                        };
                        let mut client = client;
                        let _ = client.set_nodelay(true);
                        tokio::select! {
                            _ = conn_stop.changed() => {
                                debug!(port, app = %cur.app_name, peer = %peer, "tcp bridge closed on listener stop");
                            }
                            _ = conn_epoch.changed() => {
                                debug!(port, app = %cur.app_name, peer = %peer, "tcp bridge closed on target change");
                            }
                            res = tokio::io::copy_bidirectional(&mut client, &mut tunnel) => {
                                if let Err(e) = res {
                                    debug!(port, app = %cur.app_name, peer = %peer, error = %e, "tcp bridge ended");
                                }
                            }
                        }
                    });
                }
            });
            statuses.push(PortBindState {
                port,
                bound: true,
                error: None,
            });
            listeners.insert(
                port,
                ListenerEntry {
                    target,
                    bridge_epoch: epoch_tx,
                    stop_tx,
                    task,
                },
            );
        }
        if registry.set_transport_statuses(false, statuses) {
            let _ = events_tx.send(BroadcastEvent {
                event: LiveEvent::GatewayUpdated,
                scope: EventScope::AdminOnly,
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::MasterKey;
    use crate::db::{now_iso, AppDbRecord, AppRouteDbRecord};
    use berth_common::{HealthMode, RouteKind, TunnelMux};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    #[tokio::test]
    async fn tcp_gateway_hot_switches_target_without_rebind_and_closes_on_stop() {
        let store = Store::open_in_memory(MasterKey::from_bytes([44u8; 32])).unwrap();
        let admin = store.ensure_test_admin();
        let (node, _) = store.create_node("tcp-node", "test").unwrap();
        let now = now_iso();

        let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let public_port = probe.local_addr().unwrap().port();
        drop(probe);

        store
            .upsert_app(&AppDbRecord {
                id: "tcp-app-id".into(),
                name: "tcp-echo".into(),
                owner_user_id: admin.id.clone(),
                agent_key_id: None,
                deployed_by: "admin".into(),
                node_id: node.id.clone(),
                status: "running".into(),
                active_release: None,
                previous_release: None,
                port: 7777,
                health_mode: HealthMode::Tcp,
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
                id: "tcp-route-id".into(),
                app_id: "tcp-app-id".into(),
                kind: RouteKind::Port,
                protocol: AppProtocol::Tcp,
                domain: None,
                public_port,
                container_port: 7777,
                created_at: now.clone(),
            })
            .unwrap();

        let (hub_mux, mut hub_out) = TunnelMux::new(true);
        let (node_mux, mut node_out) = TunnelMux::new(false);
        let hub = NodeHub::new();
        hub.register_tunnel(node.id.clone(), hub_mux.clone()).await;

        let node_for_pump = node_mux.clone();
        let pump_hub_to_node = tokio::spawn(async move {
            while let Some(frame) = hub_out.recv().await {
                if let Some((target, mut stream)) = node_for_pump.handle_frame(&frame) {
                    tokio::spawn(async move {
                        let mut buf = [0u8; 64];
                        while let Ok(n) = stream.read(&mut buf).await {
                            if n == 0 {
                                break;
                            }
                            let prefix = if target.ends_with(":8888") {
                                b"v2:"
                            } else {
                                b"v1:"
                            };
                            if stream.write_all(prefix).await.is_err()
                                || stream.write_all(&buf[..n]).await.is_err()
                            {
                                break;
                            }
                        }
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
        let gateway = TcpGateway::default();
        gateway
            .reconcile(&store, &hub, &[], &registry, &events_tx)
            .await;

        let mut client = TcpStream::connect(("127.0.0.1", public_port))
            .await
            .unwrap();
        client.write_all(b"ping").await.unwrap();
        let mut reply = [0u8; 7];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"v1:ping");

        // Change container_port on same public_port -> hot-switch without EADDRINUSE!
        store
            .replace_app_routes(
                "tcp-app-id",
                &[AppRouteDbRecord {
                    id: "tcp-route-id-2".into(),
                    app_id: "tcp-app-id".into(),
                    kind: RouteKind::Port,
                    protocol: AppProtocol::Tcp,
                    domain: None,
                    public_port,
                    container_port: 8888,
                    created_at: now,
                }],
            )
            .unwrap();
        gateway
            .reconcile(&store, &hub, &[], &registry, &events_tx)
            .await;
        assert_eq!(
            registry
                .snapshot()
                .get(&(public_port, false))
                .map(|s| s.bound),
            Some(true)
        );
        // Old bridge terminates promptly on target switch.
        let mut eof_buf = [0u8; 8];
        let closed = tokio::time::timeout(Duration::from_secs(2), client.read(&mut eof_buf))
            .await
            .expect("old TCP bridge should close on hot target switch");
        assert!(matches!(closed, Ok(0) | Err(_)));

        // New connection immediately routes to container :8888.
        let mut client2 = TcpStream::connect(("127.0.0.1", public_port))
            .await
            .unwrap();
        client2.write_all(b"pong").await.unwrap();
        let mut reply2 = [0u8; 7];
        client2.read_exact(&mut reply2).await.unwrap();
        assert_eq!(&reply2, b"v2:pong");

        // Stop app -> reconcile terminates listener and releases port cleanly.
        let mut stopped = store.get_app_by_name("tcp-echo").unwrap().unwrap();
        stopped.status = "stopped".into();
        store.upsert_app(&stopped).unwrap();
        gateway
            .reconcile(&store, &hub, &[], &registry, &events_tx)
            .await;
        assert!(registry.snapshot().is_empty());

        hub.kick(&node.id).await;
        pump_hub_to_node.abort();
        pump_node_to_hub.abort();
    }

    #[tokio::test]
    async fn tcp_gateway_exits_promptly_when_shutdown_presignaled() {
        let store = Store::open_in_memory(MasterKey::from_bytes([78u8; 32])).unwrap();
        let hub = NodeHub::default();
        let registry = PortListenerRegistry::default();
        let (_notify_tx, notify_rx) = watch::channel(0u64);
        let (events_tx, _) = broadcast::channel(8);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        shutdown_tx.send(true).unwrap();

        tokio::time::timeout(
            Duration::from_secs(2),
            TcpGateway::run(
                store,
                hub,
                vec![],
                registry,
                notify_rx,
                events_tx,
                shutdown_rx,
            ),
        )
        .await
        .expect("TcpGateway::run must exit immediately on pre-signaled shutdown");
    }
}
