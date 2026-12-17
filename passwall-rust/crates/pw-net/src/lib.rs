pub mod conflict;
pub mod dns;
pub mod nft;

use thiserror::Error;

#[derive(Debug, Error)]
pub enum NetError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("command `{cmd}` failed: {stderr}")]
    CommandFailed { cmd: String, stderr: String },
    #[error("conflict detected: {0}")]
    Conflict(String),
}

#[cfg(test)]
mod tests {
    use super::*;
    use pw_model::{AclRule, GlobalConfig, TcpProxyWay};

    #[test]
    fn render_nft_atomic_script_has_required_sets_and_chains() {
        let mut cfg = GlobalConfig::with_defaults();
        cfg.acl_enable = true;
        let input = nft::NftRenderInput {
            config: cfg,
            redir_port: 1042,
            dns_redirect_port: 11410,
            effective_tcp_way: TcpProxyWay::Tproxy,
            vps_ipv4: vec!["1.2.3.4".into()],
            vps_ipv6: vec![],
            wan_ipv4: vec!["192.168.11.3".into()],
            wan_ipv6: vec![],
            chnroute_ipv4: vec!["223.5.5.0/24".into()],
            chnroute_ipv6: vec![],
            direct_ipv4: vec![],
            proxy_ipv4: vec![],
            block_ipv4: vec![],
            acls: vec![
                AclRule {
                    id: "a1".into(),
                    enabled: true,
                    remarks: "NoProxyTV".into(),
                    sources: vec!["192.168.1.50".into()],
                    mode: "disable".into(),
                    ..Default::default()
                },
                AclRule {
                    id: "a2".into(),
                    enabled: true,
                    remarks: "GlobalMac".into(),
                    sources: vec!["AA:BB:CC:DD:EE:FF".into()],
                    mode: "global".into(),
                    ..Default::default()
                },
            ],
            use_fakedns: true,
        };
        let script = nft::render_nft_script(&input);
        assert!(script.contains("table inet passwall_rs"));
        assert!(script.contains("flush table inet passwall_rs"));
        assert!(script.contains("set psw_vps"));
        assert!(script.contains("1.2.3.4"));
        assert!(script.contains("tproxy ip to :1042"));
        assert!(script.contains("redirect to :11410"));
        assert!(script.contains("198.18.0.0/16"));
        assert!(script.contains("ip saddr 192.168.1.50 return"));
        assert!(script.contains("ether saddr aa:bb:cc:dd:ee:ff ip protocol tcp"));
        assert!(script.contains("flags interval, timeout"));
    }

    #[test]
    fn redirect_mode_does_not_hijack_ipv6_when_ipv6_tproxy_disabled() {
        let mut cfg = GlobalConfig::with_defaults();
        cfg.forwarding.tcp_proxy_way = TcpProxyWay::Redirect;
        cfg.forwarding.ipv6_tproxy = false;
        let input = nft::NftRenderInput {
            config: cfg,
            redir_port: 1042,
            dns_redirect_port: 11410,
            effective_tcp_way: TcpProxyWay::Redirect,
            vps_ipv4: vec![],
            vps_ipv6: vec![],
            wan_ipv4: vec![],
            wan_ipv6: vec![],
            chnroute_ipv4: vec![],
            chnroute_ipv6: vec![],
            direct_ipv4: vec![],
            proxy_ipv4: vec![],
            block_ipv4: vec![],
            acls: vec![],
            use_fakedns: true,
        };
        let script = nft::render_nft_script(&input);
        assert!(!script.contains("meta l4proto tcp tcp dport"));
        assert!(!script.contains("meta l4proto tcp redirect"));
        assert!(script.contains("ip protocol tcp tcp dport"));
        assert!(script.contains("ip6 daddr @psw_chn6 return"));
        assert!(!script.contains("ip6 nexthdr tcp tcp dport"));
    }

    #[test]
    fn manual_domain_lists_merge_into_chinadns_and_dnsmasq() {
        let base = std::env::temp_dir().join(format!("pw_net_test_{}", std::process::id()));
        let rules_dir = base.join("rules");
        let run_dir = base.join("run");
        let dm_dir = base.join("dnsmasq.d");
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&rules_dir).unwrap();
        std::fs::write(rules_dir.join("direct_host"), "my-direct.example.com\n# comment\n").unwrap();
        std::fs::write(rules_dir.join("proxy_host"), "my-proxy.example.org\n").unwrap();
        std::fs::write(rules_dir.join("block_host"), "ads.example.net\n").unwrap();

        let cfg = GlobalConfig::with_defaults();
        let (gfw, chn) = dns::prepare_merged_domain_files(&cfg, &rules_dir, &run_dir, &dm_dir);
        assert!(gfw.as_ref().is_some_and(|p| std::fs::read_to_string(p).unwrap().contains("my-proxy.example.org")));
        assert!(chn.as_ref().is_some_and(|p| std::fs::read_to_string(p).unwrap().contains("my-direct.example.com")));
        assert!(std::fs::read_to_string(dm_dir.join("block_host.conf")).unwrap().contains("address=/ads.example.net/"));
        let _ = std::fs::remove_dir_all(&base);
    }
}
