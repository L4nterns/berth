pub mod egress_proxy;
pub mod node;
pub mod oci_proxy;
pub mod routes;

pub use node::{
    container_name, image_tag, inspect_local_containers_standalone, network_name,
    prune_orphan_volumes_standalone, purge_managed_docker_resources_standalone, volume_name,
    LocalManagedContainer, LocalNode, LocalNodeConfig, PurgeDockerReport, StandaloneDockerSnapshot,
    DEFAULT_MAX_IMAGE_SIZE_MB,
};
pub use routes::RouteTable;

/// Resolves once the watch channel flag becomes `true`.
/// If the sender is dropped before signaling `true`, this future stays pending forever
/// so `tokio::select!` cancellation branches never fire spuriously.
pub(crate) async fn wait_flag_true(rx: &mut tokio::sync::watch::Receiver<bool>) {
    loop {
        if *rx.borrow() {
            return;
        }
        if rx.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
    }
}
