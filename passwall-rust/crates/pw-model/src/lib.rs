pub mod config;
pub mod net_addr;
pub mod node;
pub mod store;
pub mod uci;

pub use config::*;
pub use net_addr::*;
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

    #[test]
    fn corrupted_nodes_json_returns_error_and_backup_is_preserved() {
        let tmp = std::env::temp_dir().join(format!("pw_model_corrupt_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        let store = Store::new(&tmp);

        // Missing file -> empty Ok
        assert!(store.load_nodes().unwrap().is_empty());

        // Save valid nodes twice -> creates nodes.json.bak
        let mut n1 = Node::default();
        n1.id = "n_keep".into();
        n1.address = "1.1.1.1".into();
        store.save_nodes(&[n1.clone()]).unwrap();
        let mut n2 = n1.clone();
        n2.id = "n_keep_2".into();
        store.save_nodes(&[n1, n2]).unwrap();
        assert!(tmp.join("nodes.json.bak").exists());

        // Corrupt nodes.json -> load_nodes must return Err
        std::fs::write(tmp.join("nodes.json"), "{broken json").unwrap();
        assert!(store.load_nodes().is_err());

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn route_table_validation_rejects_reserved_tables() {
        let mut fwd = ForwardingConfig::default();
        assert_eq!(fwd.validated_route_table().unwrap(), 101);
        fwd.route_table = 0;
        assert_eq!(fwd.validated_route_table().unwrap(), 101);
        fwd.route_table = 120;
        assert_eq!(fwd.validated_route_table().unwrap(), 120);
        for reserved in [253, 254, 255] {
            fwd.route_table = reserved;
            assert!(fwd.validated_route_table().is_err());
        }
    }

    #[test]
    fn empty_and_whitespace_nodes_json_are_rejected_while_valid_empty_array_works() {
        let tmp = std::env::temp_dir().join(format!("pw_model_ws_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        let store = Store::new(&tmp);
        store.ensure_dir().unwrap();

        // Missing -> Ok([])
        assert!(store.load_nodes().unwrap().is_empty());

        // Valid empty JSON array -> Ok([])
        std::fs::write(tmp.join("nodes.json"), "[]\n").unwrap();
        assert!(store.load_nodes().unwrap().is_empty());

        // 0-byte truncated file -> Err
        std::fs::write(tmp.join("nodes.json"), "").unwrap();
        assert!(store.load_nodes().is_err());

        // Whitespace-only file -> Err
        std::fs::write(tmp.join("nodes.json"), "   \n\t  ").unwrap();
        assert!(store.load_nodes().is_err());

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn save_snapshot_aborts_cleanly_on_directory_collision_and_recovers_tx_pending() {
        let tmp = std::env::temp_dir().join(format!("pw_model_snap_tx_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        let store = Store::new(&tmp);

        let mut old_snap = StoreSnapshot {
            config: GlobalConfig::with_defaults(),
            ..Default::default()
        };
        old_snap.config.node = Some("old_node".into());
        old_snap.nodes.push(Node {
            id: "old_node".into(),
            address: "1.1.1.1".into(),
            ..Default::default()
        });
        store.save_snapshot(&old_snap).unwrap();

        // Replace nodes.json with a directory to force failure mid-commit
        std::fs::remove_file(tmp.join("nodes.json")).unwrap();
        std::fs::create_dir(tmp.join("nodes.json")).unwrap();

        let mut new_snap = old_snap.clone();
        new_snap.config.node = Some("new_node".into());
        new_snap.nodes[0].id = "new_node".into();
        assert!(store.save_snapshot(&new_snap).is_err());

        // config.toml must STILL point to old_node (not half-updated to new_node!)
        assert_eq!(store.load_config().unwrap().node.as_deref(), Some("old_node"));

        // Restore nodes.json file and simulate interrupted tx_pending recovery
        std::fs::remove_dir(tmp.join("nodes.json")).unwrap();
        store.save_snapshot(&old_snap).unwrap();
        let cur_ptr = std::fs::read_to_string(tmp.join(".snapshots/current")).unwrap();
        // Corrupt top-level config.toml to simulate half-projected crash, set tx_pending
        let mut mixed_cfg = old_snap.config.clone();
        mixed_cfg.node = Some("half_written".into());
        store.save_config(&mixed_cfg).unwrap();
        std::fs::write(tmp.join(".snapshots/tx_pending"), cur_ptr.as_bytes()).unwrap();

        let recovered = store.load_snapshot().unwrap();
        assert_eq!(recovered.config.node.as_deref(), Some("old_node"));
        assert!(!tmp.join(".snapshots/tx_pending").exists());

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn empty_or_unrelated_uci_import_is_rejected() {
        assert!(uci::import_uci_str("").is_err());
        assert!(uci::import_uci_str("   \n# just a comment\n").is_err());
        assert!(uci::import_uci_str("config interface 'lan'\n\toption proto 'static'\n").is_err());
        // Issue 03/07: bare PassWall section headers, unrecognized global_other, bogus socks, or incomplete nodes must be rejected
        assert!(uci::import_uci_str("config global\n").is_err());
        assert!(uci::import_uci_str("config global_other\n\toption foo 'bar'\n").is_err());
        assert!(uci::import_uci_str("config global\n\toption bogus ''\n").is_err());
        assert!(uci::import_uci_str("config socks 's1'\n\toption bogus 'x'\n").is_err());
        assert!(uci::import_uci_str("config nodes 'n1'\n\toption type 'Tachyon'\n\toption protocol 'vless'\n").is_err());
        assert!(uci::import_uci_str("config global\nconfig nodes 'n1'\n\toption type 'unsupported_core'\n").is_err());
        // Cyclic URLTest self-reference must be rejected on UCI import
        assert!(uci::import_uci_str("config nodes 'u1'\n\toption type 'Tachyon'\n\toption protocol '_urltest'\n\tlist urltest_node 'u1'\n").is_err());
        // Escaped UTF-8 inside double quotes must not panic, and 'nil' node sentinel normalizes to None
        let (snap_utf8, _) = uci::import_uci_str_with_report(
            "config global\n\toption enabled '1'\n\toption node 'nil'\nconfig nodes 'n1'\n\toption type 'Tachyon'\n\toption protocol 'vless'\n\toption remarks \"a\\中文\"\n\toption address '1.1.1.1'\n\toption port '443'\n\toption uuid '11111111-1111-1111-1111-111111111111'\n",
        )
        .unwrap();
        assert!(snap_utf8.config.node.is_none());
        assert_eq!(snap_utf8.nodes[0].remarks, "a中文");
        // Valid global-only UCI config with real options must succeed
        let (snap, rep) = uci::import_uci_str_with_report("config global\n\toption enabled '1'\n").unwrap();
        assert!(snap.config.enabled);
        assert_eq!(rep.global_fields, 1);
        // Unknown import mode must be rejected
        assert!(uci::ImportMode::parse("merg").is_err());
        assert_eq!(uci::ImportMode::parse("merge").unwrap(), uci::ImportMode::Merge);
        assert_eq!(uci::ImportMode::parse("replace").unwrap(), uci::ImportMode::Replace);
    }

    #[test]
    fn interrupted_tx_recovers_partial_and_empty_initial_dirs_and_current_failure_rolls_back() {
        let base = std::env::temp_dir().join(format!("pw_model_tx_v2_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);

        // Case 1: Only 2 files exist initially (config.toml + nodes.json, both pointing to A).
        // Simulate crash mid-projection after config.toml was overwritten by B and extra files created.
        let dir2 = base.join("partial_2");
        let store2 = Store::new(&dir2);
        let mut cfg_a = GlobalConfig::with_defaults();
        cfg_a.enabled = true;
        cfg_a.node = Some("node_a".into());
        let node_a = Node { id: "node_a".into(), address: "1.1.1.1".into(), ..Default::default() };
        store2.save_config(&cfg_a).unwrap();
        store2.save_nodes(&[node_a.clone()]).unwrap();
        assert!(!dir2.join("acls.json").exists());

        // Force `current` pointer update failure by placing a directory at `.snapshots/current`
        std::fs::create_dir_all(dir2.join(".snapshots/current")).unwrap();
        let mut snap_b = StoreSnapshot {
            config: GlobalConfig::with_defaults(),
            ..Default::default()
        };
        snap_b.config.enabled = false;
        snap_b.config.node = Some("node_b".into());
        snap_b.nodes.push(Node { id: "node_b".into(), address: "2.2.2.2".into(), ..Default::default() });
        assert!(store2.save_snapshot(&snap_b).is_err());

        // Single-file read AND full snapshot read must BOTH see consistent A, and newly added files removed!
        assert_eq!(store2.load_config().unwrap().node.as_deref(), Some("node_a"));
        assert!(store2.load_config().unwrap().enabled);
        let loaded = store2.load_snapshot().unwrap();
        assert_eq!(loaded.nodes.len(), 1);
        assert_eq!(loaded.nodes[0].id, "node_a");
        assert!(!dir2.join("acls.json").exists(), "newly added file must be removed on rollback");
        assert!(!dir2.join(".snapshots/tx_pending").exists());

        // Case 2: Unverifiable legacy tx_pending must be preserved and return Err (never silently deleted)
        std::fs::remove_dir_all(dir2.join(".snapshots/current")).unwrap();
        std::fs::write(dir2.join(".snapshots/tx_pending"), b"nonexistent_dir").unwrap();
        assert!(store2.load_config().is_err());
        assert!(dir2.join(".snapshots/tx_pending").exists());

        // Case 3: Concurrent save_snapshot + load_snapshot must never observe mixed versions or fail
        let dir3 = base.join("concurrent");
        let store3 = Store::new(&dir3);
        let mut snap1 = StoreSnapshot { config: GlobalConfig::with_defaults(), ..Default::default() };
        snap1.config.node = Some("n1".into());
        snap1.nodes.push(Node { id: "n1".into(), address: "1.1.1.1".into(), ..Default::default() });
        store3.save_snapshot(&snap1).unwrap();

        let s_writer = store3.clone();
        let s_reader = store3.clone();
        let writer = std::thread::spawn(move || {
            for i in 0..20 {
                let id = format!("n_{i}");
                let mut s = StoreSnapshot { config: GlobalConfig::with_defaults(), ..Default::default() };
                s.config.node = Some(id.clone());
                s.nodes.push(Node { id, address: "1.1.1.1".into(), ..Default::default() });
                s_writer.save_snapshot(&s).unwrap();
            }
        });
        let reader = std::thread::spawn(move || {
            for _ in 0..40 {
                let snap = s_reader.load_snapshot().unwrap();
                assert_eq!(snap.nodes.len(), 1);
                assert_eq!(snap.config.node.as_deref(), Some(snap.nodes[0].id.as_str()));
            }
        });
        writer.join().unwrap();
        reader.join().unwrap();

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn last_good_deduplicates_writes_and_backups_are_pruned_and_restorable() {
        let dir = std::env::temp_dir().join(format!("pw_model_lg_bak_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = Store::new(&dir);

        let mut snap = StoreSnapshot { config: GlobalConfig::with_defaults(), ..Default::default() };
        snap.config.node = Some("n1".into());
        snap.nodes.push(Node { id: "n1".into(), address: "1.1.1.1".into(), ..Default::default() });
        store.save_snapshot(&snap).unwrap();

        // First write persists; identical subsequent writes are skipped
        assert!(store.save_last_good_snapshot_if_changed(&snap).unwrap());
        assert!(!store.save_last_good_snapshot_if_changed(&snap).unwrap());

        // Creating 5 backups prunes down to 3
        for _ in 0..5 {
            store.backup_full_snapshot("pre_uci").unwrap();
        }
        let backups = store.list_backups().unwrap();
        assert_eq!(backups.len(), 3);

        // Overwrite with empty nodes, then restore backup
        let mut snap2 = snap.clone();
        snap2.nodes.clear();
        snap2.config.node = None;
        store.save_snapshot(&snap2).unwrap();
        assert!(store.load_nodes().unwrap().is_empty());

        let restored = store.restore_backup(&backups[0]).unwrap();
        assert_eq!(restored.nodes.len(), 1);
        assert_eq!(store.load_nodes().unwrap()[0].id, "n1");

        // Issue 04: Incomplete backup (missing manifest or missing nodes.json) must NOT be listed or restored
        let broken_bak = dir.join(".snapshots/backup_broken_000001");
        std::fs::create_dir_all(&broken_bak).unwrap();
        std::fs::copy(dir.join("config.toml"), broken_bak.join("config.toml")).unwrap();
        assert!(!store.list_backups().unwrap().contains(&"backup_broken_000001".to_string()));
        assert!(store.restore_backup("backup_broken_000001").is_err());
        assert_eq!(store.load_nodes().unwrap().len(), 1);

        // Corrupt a valid backup by removing nodes.json -> rejected without touching live nodes
        let valid_bak_dir = dir.join(".snapshots").join(&backups[0]);
        std::fs::remove_file(valid_bak_dir.join("nodes.json")).unwrap();
        assert!(!store.list_backups().unwrap().contains(&backups[0]));
        assert!(store.restore_backup(&backups[0]).is_err());
        assert_eq!(store.load_nodes().unwrap()[0].id, "n1");

        // Issue 05: Optimistic concurrency on save_config_checked rejects stale rev
        let (mut cfg_a, rev_a) = store.load_config_with_rev().unwrap();
        let (mut cfg_b, rev_b) = store.load_config_with_rev().unwrap();
        assert_eq!(rev_a, rev_b);
        cfg_a.apps.gh_proxy_url = "https://gh-proxy.org".into();
        let rev_after_a = store.save_config_checked(&cfg_a, Some(&rev_a)).unwrap();
        assert_ne!(rev_after_a, rev_a);
        cfg_b.enabled = true;
        assert!(store.save_config_checked(&cfg_b, Some(&rev_b)).is_err());
        assert_eq!(store.load_config().unwrap().apps.gh_proxy_url, "https://gh-proxy.org");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn strict_cidr_and_ipv6_dns_parsing() {
        assert_eq!(parse_strict_cidr("198.51.100.0/32", false).as_deref(), Some("198.51.100.0/32"));
        assert!(parse_strict_cidr("198.51.100.0/33", false).is_none());
        assert!(parse_strict_cidr("198.51.100.0/99", false).is_none());
        assert!(parse_strict_cidr("2001:db8::/32", false).is_none());
        assert_eq!(parse_strict_cidr("2001:db8::/128", true).as_deref(), Some("2001:db8::/128"));
        assert!(parse_strict_cidr("2001:db8::/129", true).is_none());
        assert!(parse_strict_cidr("1.2.3.4/24", true).is_none());

        assert_eq!(parse_dns_host_port("8.8.8.8", 53).unwrap(), ("8.8.8.8".into(), 53));
        assert_eq!(parse_dns_host_port("8.8.8.8:5353", 53).unwrap(), ("8.8.8.8".into(), 5353));
        assert_eq!(parse_dns_host_port("2001:db8::53", 53).unwrap(), ("2001:db8::53".into(), 53));
        assert_eq!(parse_dns_host_port("[2001:db8::53]:5353", 53).unwrap(), ("2001:db8::53".into(), 5353));
        assert_eq!(parse_dns_host_port("2001:db8::53#5353", 53).unwrap(), ("2001:db8::53".into(), 5353));
        assert_eq!(parse_dns_host_port("dns.google:853", 53).unwrap(), ("dns.google".into(), 853));
        assert_eq!(format_dns_hash("2001:db8::53", 53).unwrap(), "2001:db8::53#53");
        assert!(parse_dns_host_port("8.8.8.8:0", 53).is_err());
        assert!(parse_dns_host_port("2001:db8:::99999", 53).is_err());
    }

    #[test]
    fn iterative_graph_validator_handles_deep_acyclic_chains_and_detects_merged_cycles() {
        // Issue 02: 8000-node acyclic chain on a small 1 MiB stack thread must succeed without stack overflow
        let nodes: Vec<Node> = (0..8000usize)
            .map(|i| Node {
                id: format!("n_{i}"),
                protocol: Protocol::Vless,
                address: "1.1.1.1".into(),
                port: 443,
                chain_proxy: if i + 1 < 8000 {
                    Some(ChainProxy::Preproxy {
                        node_id: format!("n_{}", i + 1),
                    })
                } else {
                    None
                },
                ..Default::default()
            })
            .collect();
        let handle = std::thread::Builder::new()
            .stack_size(1024 * 1024)
            .spawn(move || validate_nodes_graph(&nodes))
            .unwrap();
        assert!(handle.join().unwrap().is_ok());

        // Issue 07: Merge that creates cross-snapshot cycle (a->u in base, u->a in incoming) must fail
        let mut base = StoreSnapshot::default();
        base.nodes.push(Node {
            id: "a".into(),
            chain_proxy: Some(ChainProxy::Preproxy { node_id: "u".into() }),
            ..Default::default()
        });
        base.nodes.push(Node {
            id: "u".into(),
            ..Default::default()
        });
        let mut incoming = StoreSnapshot::default();
        incoming.nodes.push(Node {
            id: "u".into(),
            chain_proxy: Some(ChainProxy::Preproxy { node_id: "a".into() }),
            ..Default::default()
        });
        assert!(uci::merge_snapshots_validated(base, incoming).is_err());
    }

    #[test]
    fn duplicate_manifest_entries_and_unexpected_absent_files_are_rejected() {
        let dir = std::env::temp_dir().join(format!("pw_model_dup_bak_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = Store::new(&dir);
        store.ensure_dir().unwrap();
        let n1 = Node { id: "keep".into(), address: "1.1.1.1".into(), ..Default::default() };
        store.save_nodes(&[n1]).unwrap();

        // Issue 13: 6 duplicate entries for config.toml with existed_before=false must be rejected
        let dup_dir = dir.join(".snapshots/backup_dup_000001");
        std::fs::create_dir_all(&dup_dir).unwrap();
        let dup_manifest = serde_json::json!({
            "version": 1,
            "files": [
                {"name":"config.toml","existed_before":false,"prev_len":0,"prev_fnv64":0},
                {"name":"config.toml","existed_before":false,"prev_len":0,"prev_fnv64":0},
                {"name":"config.toml","existed_before":false,"prev_len":0,"prev_fnv64":0},
                {"name":"config.toml","existed_before":false,"prev_len":0,"prev_fnv64":0},
                {"name":"config.toml","existed_before":false,"prev_len":0,"prev_fnv64":0},
                {"name":"config.toml","existed_before":false,"prev_len":0,"prev_fnv64":0}
            ]
        });
        std::fs::write(dup_dir.join("backup_manifest.json"), dup_manifest.to_string()).unwrap();
        assert!(!store.list_backups().unwrap().contains(&"backup_dup_000001".to_string()));
        assert!(store.restore_backup("backup_dup_000001").is_err());

        // Unexpected file present when manifest says existed_before=false must also be rejected
        let bak_path = store.backup_full_snapshot("clean").unwrap().unwrap();
        let bak_name = bak_path.file_name().unwrap().to_str().unwrap().to_string();
        assert!(store.list_backups().unwrap().contains(&bak_name));
        // acls.json did not exist when backup was taken -> plant an unverified acls.json inside backup
        std::fs::write(bak_path.join("acls.json"), b"[]\n").unwrap();
        assert!(!store.list_backups().unwrap().contains(&bak_name));
        assert!(store.restore_backup(&bak_name).is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
