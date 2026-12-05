use berth_common::RouteEntry;
use std::collections::HashMap;
use std::sync::{Arc, RwLock};

/// Thread-safe, atomic in-memory routing table used by `berth-node` to resolve
/// reverse-tunnel targets (`(protocol, app_name, port)`) to the active container IP.
#[derive(Clone, Default)]
pub struct RouteTable {
    by_app: Arc<RwLock<HashMap<String, RouteEntry>>>,
}

impl RouteTable {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn upsert(&self, entry: RouteEntry) {
        let mut by_app = self.by_app.write().expect("route table lock poisoned");
        by_app.insert(entry.app_name.clone(), entry);
    }

    pub fn remove_app(&self, app_name: &str) {
        let mut by_app = self.by_app.write().expect("route table lock poisoned");
        by_app.remove(app_name);
    }

    pub fn replace_all(&self, entries: Vec<RouteEntry>) {
        let mut by_app = self.by_app.write().expect("route table lock poisoned");
        by_app.clear();
        for entry in entries {
            by_app.insert(entry.app_name.clone(), entry);
        }
    }

    /// Updates an active container's IP in place when Docker starts or restarts a container
    /// with a new bridge IP (including post-reboot recovery when `upstream_ip` started empty).
    pub fn update_upstream_ip(&self, app_name: &str, release_id: &str, new_ip: &str) -> bool {
        if new_ip.is_empty() {
            return false;
        }
        let mut by_app = self.by_app.write().expect("route table lock poisoned");
        let Some(existing) = by_app.get_mut(app_name) else {
            return false;
        };
        if !release_id.is_empty()
            && !existing.release_id.is_empty()
            && existing.release_id != release_id
        {
            return false;
        }
        if existing.upstream_ip == new_ip {
            return false;
        }
        existing.upstream_ip = new_ip.to_string();
        true
    }

    pub fn lookup_by_app(&self, app_name: &str) -> Option<RouteEntry> {
        let by_app = self.by_app.read().expect("route table lock poisoned");
        by_app.get(app_name).cloned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use berth_common::{AllowedPort, TunnelProto};

    #[test]
    fn route_table_recovers_empty_upstream_ip_after_reboot() {
        let rt = RouteTable::new();
        rt.replace_all(vec![RouteEntry {
            app_id: "id-1".into(),
            app_name: "web".into(),
            release_id: "r1".into(),
            upstream_ip: String::new(),
            allowed_ports: vec![AllowedPort {
                protocol: TunnelProto::Tcp,
                port: 8080,
            }],
        }]);
        assert!(rt.lookup_by_app("web").unwrap().upstream_ip.is_empty());
        // Wrong release must not hijack the route.
        assert!(!rt.update_upstream_ip("web", "r2", "172.20.0.9"));
        // Matching release restores routing immediately.
        assert!(rt.update_upstream_ip("web", "r1", "172.20.0.5"));
        assert_eq!(rt.lookup_by_app("web").unwrap().upstream_ip, "172.20.0.5");
    }
}
