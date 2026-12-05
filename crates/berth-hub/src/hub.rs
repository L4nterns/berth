use anyhow::{anyhow, Result};
use berth_common::{
    format_tunnel_target, ControlToAgent, NodeCommand, NodeCommandResult, RouteEntry, TunnelMux,
    TunnelProto, TunnelStream,
};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{mpsc, oneshot, RwLock};
use uuid::Uuid;

pub struct PendingRequest {
    pub log_tx: mpsc::UnboundedSender<String>,
    pub result_tx: oneshot::Sender<NodeCommandResult>,
}

pub struct NodeHandle {
    pub tx: mpsc::UnboundedSender<ControlToAgent>,
    pub pending: Arc<RwLock<HashMap<String, PendingRequest>>>,
    conn_id: Uuid,
}

struct TunnelEntry {
    mux: Arc<TunnelMux>,
    conn_id: Uuid,
}

/// Uniform WebSocket hub for all connected `berth-node` compute servers
/// (both JSON control plane and multiplexed binary data-plane reverse tunnels).
#[derive(Clone, Default)]
pub struct NodeHub {
    nodes: Arc<RwLock<HashMap<String, NodeHandle>>>,
    tunnels: Arc<RwLock<HashMap<String, TunnelEntry>>>,
}

impl NodeHub {
    pub fn new() -> Self {
        Self::default()
    }

    pub async fn register(
        &self,
        node_id: String,
        tx: mpsc::UnboundedSender<ControlToAgent>,
    ) -> (Arc<RwLock<HashMap<String, PendingRequest>>>, Uuid) {
        let pending = Arc::new(RwLock::new(HashMap::new()));
        let conn_id = Uuid::new_v4();
        let previous = {
            let mut guard = self.nodes.write().await;
            guard.insert(
                node_id,
                NodeHandle {
                    tx,
                    pending: pending.clone(),
                    conn_id,
                },
            )
        };
        if let Some(handle) = previous {
            let mut requests = handle.pending.write().await;
            for (_, req) in requests.drain() {
                let _ = req.result_tx.send(NodeCommandResult::Error {
                    message: "Server node reconnected; the previous connection was replaced".into(),
                });
            }
        }
        (pending, conn_id)
    }

    pub async fn unregister(&self, node_id: &str, conn_id: Uuid) {
        let removed = {
            let mut guard = self.nodes.write().await;
            if guard.get(node_id).map(|h| h.conn_id) == Some(conn_id) {
                guard.remove(node_id)
            } else {
                None
            }
        };
        if let Some(handle) = removed {
            drain_pending(handle).await;
        }
    }

    /// Immediately severs both the control channel (dropping `NodeHandle.tx`, which wakes the WS
    /// writer/reader to close) and the reverse tunnel (`mux.close_all()`).
    pub async fn kick(&self, node_id: &str) {
        let removed = {
            let mut guard = self.nodes.write().await;
            guard.remove(node_id)
        };
        if let Some(handle) = removed {
            drain_pending(handle).await;
        }
        let removed_tunnel = {
            let mut guard = self.tunnels.write().await;
            guard.remove(node_id)
        };
        if let Some(entry) = removed_tunnel {
            entry.mux.close_all();
        }
    }

    /// Immediately severs all connected nodes and tunnels (used during graceful Hub shutdown).
    pub async fn kick_all(&self) {
        let removed_nodes: Vec<NodeHandle> = {
            let mut guard = self.nodes.write().await;
            guard.drain().map(|(_, h)| h).collect()
        };
        for handle in removed_nodes {
            drain_pending(handle).await;
        }
        let removed_tunnels: Vec<TunnelEntry> = {
            let mut guard = self.tunnels.write().await;
            guard.drain().map(|(_, t)| t).collect()
        };
        for entry in removed_tunnels {
            entry.mux.close_all();
        }
    }

    pub async fn register_tunnel(&self, node_id: String, mux: Arc<TunnelMux>) -> Uuid {
        let conn_id = Uuid::new_v4();
        let previous = {
            let mut guard = self.tunnels.write().await;
            guard.insert(node_id, TunnelEntry { mux, conn_id })
        };
        if let Some(prev) = previous {
            prev.mux.close_all();
        }
        conn_id
    }

    pub async fn unregister_tunnel(&self, node_id: &str, conn_id: Uuid) {
        let removed = {
            let mut guard = self.tunnels.write().await;
            if guard.get(node_id).map(|e| e.conn_id) == Some(conn_id) {
                guard.remove(node_id)
            } else {
                None
            }
        };
        if let Some(entry) = removed {
            entry.mux.close_all();
        }
    }

    pub async fn open_tunnel_stream(
        &self,
        node_id: &str,
        app_name: &str,
        container_port: u16,
    ) -> Result<TunnelStream> {
        if container_port == 0 {
            return Err(anyhow!("Invalid container port 0 for tunnel stream"));
        }
        let mux = {
            let guard = self.tunnels.read().await;
            guard
                .get(node_id)
                .map(|entry| entry.mux.clone())
                .ok_or_else(|| anyhow!("Server tunnel is currently offline"))?
        };
        let target = format_tunnel_target(TunnelProto::Tcp, app_name, container_port);
        mux.open_stream(&target)
            .map_err(|e| anyhow!("Failed to open tunnel stream: {e}"))
    }

    /// Opens a stream whose node-side handler binds a datagram socket instead of dialing TCP.
    pub async fn open_udp_tunnel_stream(
        &self,
        node_id: &str,
        app_name: &str,
        container_port: u16,
    ) -> Result<TunnelStream> {
        if container_port == 0 {
            return Err(anyhow!("Invalid container port 0 for UDP tunnel stream"));
        }
        let mux = {
            let guard = self.tunnels.read().await;
            guard
                .get(node_id)
                .map(|entry| entry.mux.clone())
                .ok_or_else(|| anyhow!("Server tunnel is currently offline"))?
        };
        let target = format_tunnel_target(TunnelProto::Udp, app_name, container_port);
        mux.open_stream(&target)
            .map_err(|e| anyhow!("Failed to open UDP tunnel stream: {e}"))
    }

    pub async fn online_node_ids(&self) -> Vec<String> {
        self.nodes.read().await.keys().cloned().collect()
    }

    pub async fn is_online(&self, node_id: &str) -> bool {
        self.nodes.read().await.contains_key(node_id)
    }

    pub async fn is_tunnel_connected(&self, node_id: &str) -> bool {
        self.tunnels.read().await.contains_key(node_id)
    }

    pub async fn connected_tunnel_ids(&self) -> HashSet<String> {
        self.tunnels.read().await.keys().cloned().collect()
    }

    pub async fn sync_routes(&self, node_id: &str, routes: Vec<RouteEntry>) -> bool {
        let tx = {
            let guard = self.nodes.read().await;
            guard.get(node_id).map(|handle| handle.tx.clone())
        };
        match tx {
            Some(tx) => tx.send(ControlToAgent::SyncRoutes { routes }).is_ok(),
            None => false,
        }
    }

    pub async fn execute(
        &self,
        node_id: &str,
        command: NodeCommand,
        log_tx: mpsc::UnboundedSender<String>,
    ) -> Result<NodeCommandResult> {
        self.execute_cancellable(node_id, command, log_tx, None)
            .await
    }

    pub async fn execute_cancellable(
        &self,
        node_id: &str,
        command: NodeCommand,
        log_tx: mpsc::UnboundedSender<String>,
        cancel_rx: Option<oneshot::Receiver<()>>,
    ) -> Result<NodeCommandResult> {
        let timeout = command_timeout(&command);
        let (tx, pending_map) = {
            let guard = self.nodes.read().await;
            let handle = guard
                .get(node_id)
                .ok_or_else(|| anyhow!("Target server node is currently offline"))?;
            (handle.tx.clone(), handle.pending.clone())
        };

        let request_id = Uuid::new_v4().to_string();
        let (result_tx, result_rx) = oneshot::channel();
        {
            let mut map = pending_map.write().await;
            map.insert(request_id.clone(), PendingRequest { log_tx, result_tx });
        }

        if tx
            .send(ControlToAgent::Execute {
                request_id: request_id.clone(),
                command: Box::new(command),
            })
            .is_err()
        {
            pending_map.write().await.remove(&request_id);
            return Err(anyhow!("Failed to send command to server node"));
        }

        let cancel_wait = async {
            match cancel_rx {
                Some(rx) => {
                    let _ = rx.await;
                }
                None => std::future::pending::<()>().await,
            }
        };
        let timeout_wait = async {
            match timeout {
                Some(limit) => tokio::time::sleep(limit).await,
                None => std::future::pending::<()>().await,
            }
        };

        tokio::select! {
            res = result_rx => match res {
                Ok(outcome) => Ok(outcome),
                Err(_) => Err(anyhow!("Server node connection dropped before completing command")),
            },
            _ = cancel_wait => {
                pending_map.write().await.remove(&request_id);
                let _ = tx.send(ControlToAgent::Cancel { request_id });
                Ok(NodeCommandResult::LogsComplete)
            }
            _ = timeout_wait => {
                pending_map.write().await.remove(&request_id);
                let _ = tx.send(ControlToAgent::Cancel { request_id });
                Err(anyhow!("Server node did not complete the command in time"))
            }
        }
    }
}

async fn drain_pending(handle: NodeHandle) {
    let mut pending = handle.pending.write().await;
    for (_, req) in pending.drain() {
        let _ = req.result_tx.send(NodeCommandResult::Error {
            message: "Server node disconnected during operation".into(),
        });
    }
}

fn command_timeout(command: &NodeCommand) -> Option<Duration> {
    match command {
        NodeCommand::Deploy { .. } => Some(Duration::from_secs(15 * 60)),
        NodeCommand::ActivateRelease { .. } => Some(Duration::from_secs(10 * 60)),
        NodeCommand::Stop { .. } | NodeCommand::Remove { .. } => Some(Duration::from_secs(300)),
        NodeCommand::CleanupRelease { .. } => Some(Duration::from_secs(60)),
        NodeCommand::Logs { follow: false, .. } => Some(Duration::from_secs(30)),
        NodeCommand::Logs { follow: true, .. } => None,
    }
}
