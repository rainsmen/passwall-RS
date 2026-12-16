pub mod config;
pub mod node;
pub mod store;
pub mod uci;

pub use config::*;
pub use node::*;
pub use store::Store;

use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ModelError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("TOML deserialize error: {0}")]
    TomlDe(#[from] toml::de::Error),
    #[error("TOML serialize error: {0}")]
    TomlSer(#[from] toml::ser::Error),
    #[error("invalid data: {0}")]
    Invalid(String),
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct StoreSnapshot {
    pub config: GlobalConfig,
    pub nodes: Vec<Node>,
    pub shunt_rules: Vec<ShuntRule>,
    pub acls: Vec<AclRule>,
    pub socks: Vec<SocksService>,
    pub subscriptions: Vec<Subscription>,
}

impl StoreSnapshot {
    pub fn find_node(&self, id: &str) -> Option<&Node> {
        self.nodes.iter().find(|n| n.id == id)
    }

    pub fn find_socks(&self, id: &str) -> Option<&SocksService> {
        self.socks.iter().find(|s| s.id == id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn import_default_passwall_uci_roundtrip() {
        let sample = include_str!("../../../../openwrt-passwall/luci-app-passwall/root/usr/share/passwall/0_default_config");
        let snap = uci::import_uci_str(sample).expect("parse 0_default_config");
        assert_eq!(snap.config.node_socks_port, 1070);
        assert_eq!(snap.config.apps.tachyon_file, "/usr/bin/tachyon-core");
        assert_eq!(snap.config.apps.tachyon_variant, TachyonVariant::Light);
        assert!(snap.shunt_rules.len() >= 6);
        let myshunt = snap.find_node("myshunt").expect("myshunt node");
        assert_eq!(myshunt.protocol, Protocol::Shunt);
        let shunt = myshunt.shunt.as_ref().expect("shunt config");
        assert_eq!(shunt.default_node, "_direct");
        assert!(shunt.rules.contains_key("Proxy"));
        assert!(shunt.rules.contains_key("Direct"));

        let tmp = std::env::temp_dir().join(format!("pw_model_test_{}", std::process::id()));
        let store = Store::new(&tmp);
        store.save_snapshot(&snap).expect("save_snapshot");
        let loaded = store.load_snapshot().expect("load_snapshot");
        assert_eq!(loaded.nodes.len(), snap.nodes.len());
        assert_eq!(loaded.shunt_rules.len(), snap.shunt_rules.len());
        assert_eq!(loaded.config.apps.tachyon_file, "/usr/bin/tachyon-core");
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
