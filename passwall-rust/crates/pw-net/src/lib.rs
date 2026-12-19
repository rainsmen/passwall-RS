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
    #[error("apply failed ({cause}); rollback cleanup incomplete: {}", teardown_errors.join(" | "))]
    ApplyRollbackIncomplete {
        cause: String,
        remaining: nft::AppliedNetwork,
        teardown_errors: Vec<String>,
    },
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
            direct_ipv6: vec![],
            proxy_ipv4: vec![],
            proxy_ipv6: vec![],
            block_ipv4: vec![],
            block_ipv6: vec![],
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
            direct_ipv6: vec![],
            proxy_ipv4: vec![],
            proxy_ipv6: vec![],
            block_ipv4: vec![],
            block_ipv6: vec![],
            acls: vec![],
            use_fakedns: true,
        };
        let script = nft::render_nft_script(&input);
        assert!(!script.contains("meta l4proto tcp tcp dport"));
        assert!(!script.contains("meta l4proto tcp redirect"));
        assert!(script.contains("ip protocol tcp tcp dport"));
        assert!(script.contains("ip6 daddr @psw_chn6 return"));
        assert!(!script.contains("meta nfproto ipv6 meta l4proto tcp tcp dport"));
    }

    #[test]
    fn manual_domain_lists_stay_separate_from_regional_lists_and_flag_conflicts() {
        let base = std::env::temp_dir().join(format!("pw_net_test_{}", std::process::id()));
        let rules_dir = base.join("rules");
        let run_dir = base.join("run");
        let dm_dir = base.join("dnsmasq.d");
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&rules_dir).unwrap();
        std::fs::write(rules_dir.join("chnlist"), "baidu.com\n").unwrap();
        std::fs::write(rules_dir.join("gfwlist"), "google.com\n").unwrap();
        std::fs::write(rules_dir.join("direct_host"), "my-direct.example.com\noverlap.example.com\n# comment\n").unwrap();
        std::fs::write(rules_dir.join("proxy_host"), "my-proxy.example.org\noverlap.example.com\n").unwrap();
        std::fs::write(rules_dir.join("block_host"), "ads.example.net\n").unwrap();

        // Return-to-China preset with GFWList disabled: direct_host MUST NOT enter chnlist,
        // and proxy_host MUST remain active in its own manual list!
        let mut cfg = GlobalConfig::with_defaults();
        cfg.proxy.chn_list = "proxy".into();
        cfg.proxy.use_gfw_list = false;
        cfg.proxy.use_direct_list = true;
        cfg.proxy.use_proxy_list = true;

        let prep = dns::prepare_domain_rule_files(&cfg, &rules_dir, &run_dir, &dm_dir);
        assert!(prep.gfwlist_file.is_none());
        let chn_txt = std::fs::read_to_string(prep.chnlist_file.as_ref().unwrap()).unwrap();
        assert!(chn_txt.contains("baidu.com"));
        assert!(!chn_txt.contains("my-direct.example.com"), "direct_host must never be merged into chnlist");
        let direct_txt = std::fs::read_to_string(prep.direct_host_file.as_ref().unwrap()).unwrap();
        assert!(direct_txt.contains("my-direct.example.com"));
        let proxy_txt = std::fs::read_to_string(prep.proxy_host_file.as_ref().unwrap()).unwrap();
        assert!(proxy_txt.contains("my-proxy.example.org"));
        assert!(!proxy_txt.contains("overlap.example.com"), "direct_host must take precedence on conflict");
        assert_eq!(prep.conflicts.len(), 1);
        assert!(std::fs::read_to_string(dm_dir.join("block_host.conf")).unwrap().contains("address=/ads.example.net/"));

        let (dc, pc) = dns::write_dnsmasq_manual_shunt_rules(
            &cfg,
            &dm_dir,
            "2001:db8::53",
            15363,
            prep.direct_host_file.as_deref(),
            prep.proxy_host_file.as_deref(),
            true,
        )
        .unwrap();
        assert_eq!((dc, pc), (2, 1));
        let d_conf = std::fs::read_to_string(dm_dir.join("shunt_direct.conf")).unwrap();
        assert!(d_conf.contains("server=/my-direct.example.com/2001:db8::53#53"));
        assert!(d_conf.contains("nftset=/my-direct.example.com/4#inet#passwall_rs#psw_direct_dyn,6#inet#passwall_rs#psw_direct_dyn6"));
        let p_conf = std::fs::read_to_string(dm_dir.join("shunt_proxy.conf")).unwrap();
        assert!(p_conf.contains("nftset=/my-proxy.example.org/4#inet#passwall_rs#psw_proxy_dyn"));

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn teardown_commands_remove_only_own_routes_never_flush() {
        let cmds = nft::build_teardown_commands(120);
        for (bin, args) in &cmds {
            assert!(
                !args.iter().any(|a| a == "flush"),
                "teardown command must never flush an entire route table: {bin} {args:?}"
            );
        }
        assert!(cmds.iter().any(|(b, a)| {
            *b == "ip"
                && a == &["route", "del", "local", "0.0.0.0/0", "dev", "lo", "table", "120"]
        }));
        assert!(cmds.iter().any(|(b, a)| {
            *b == "ip"
                && a == &["-6", "route", "del", "local", "::/0", "dev", "lo", "table", "120"]
        }));
        assert!(cmds.iter().any(|(b, a)| {
            *b == "ip"
                && a == &["rule", "del", "fwmark", nft::TPROXY_MARK, "lookup", "120"]
        }));
    }

    #[test]
    fn conflict_detection_allows_own_entries_and_flags_foreign_table_usage() {
        // Own PassWall-RS entries must NOT trigger conflicts
        let own_v4_rules = "0:\tfrom all lookup local\n32765:\tfrom all fwmark 0x50005732 lookup 101\n";
        let own_v6_rules = "32765:\tfrom all fwmark 0x50005732 lookup 101\n";
        let own_v4_routes = "local default dev lo scope host\n";
        let own_v6_routes = "local ::/0 dev lo metric 1024 pref medium\n";
        assert!(
            conflict::find_foreign_route_table_conflicts(
                101,
                own_v4_rules,
                own_v6_rules,
                own_v4_routes,
                own_v6_routes,
            )
            .is_empty()
        );

        // Foreign policy rule or unrelated route in table 101 MUST trigger conflicts
        let foreign_v4_rules = "1000:\tfrom 192.168.10.0/24 lookup 101\n";
        let foreign_v4_routes = "10.20.0.0/16 via 192.168.1.1 dev eth0\n";
        let found = conflict::find_foreign_route_table_conflicts(
            101,
            foreign_v4_rules,
            "",
            foreign_v4_routes,
            "",
        );
        assert_eq!(found.len(), 2);
        assert!(found[0].contains("IPv4 policy routing table 101"));
        assert!(found[1].contains("IPv4 routing table 101"));
    }

    #[test]
    fn apply_nft_rejects_reserved_route_table() {
        let dummy = std::path::Path::new("/nonexistent/passwall.nft");
        for reserved in [0, 253, 254, 255] {
            assert!(nft::apply_nft(dummy, false, reserved).is_err());
        }
    }

    #[test]
    fn conflict_detection_flags_local_default_route_when_own_fwmark_missing() {
        // Without PassWall-RS's unique fwmark rule, even a `local default dev lo` route is foreign
        let found = conflict::find_foreign_route_table_conflicts(
            101,
            "0:\tfrom all lookup local\n",
            "",
            "local default dev lo scope host\n",
            "",
        );
        assert_eq!(found.len(), 1);
        assert!(found[0].contains("non-PassWall route"));
    }

    #[test]
    fn apply_nft_rolls_back_in_reverse_order_on_io_error_and_nonzero_exit() {
        use std::io;
        let dummy = std::path::Path::new("/tmp/test.nft");

        // Failure at step 2 (`ip rule add` missing binary -> io::Error NotFound) MUST still roll back `nft`
        let mut log: Vec<String> = Vec::new();
        let res = nft::apply_nft_with_runner(dummy, true, 120, |bin, args| {
            let line = format!("{bin} {}", args.join(" "));
            log.push(line.clone());
            if bin == "ip" && args.first() == Some(&"rule") && args.get(1) == Some(&"add") {
                return Err(NetError::Io(io::Error::new(io::ErrorKind::NotFound, "ip not found")));
            }
            Ok(())
        });
        assert!(res.is_err());
        assert!(
            log.iter().any(|c| c == "nft delete table inet passwall_rs"),
            "nft table was not rolled back on ip spawn I/O error: {log:?}"
        );

        // Failure at step 5 (`ip -6 route replace` non-zero) MUST roll back v6 rule, v4 route, v4 rule, nft in reverse order
        let mut log2: Vec<String> = Vec::new();
        let res2 = nft::apply_nft_with_runner(dummy, true, 120, |bin, args| {
            let line = format!("{bin} {}", args.join(" "));
            log2.push(line.clone());
            if bin == "ip" && args.first() == Some(&"-6") && args.get(1) == Some(&"route") && args.get(2) == Some(&"replace") {
                return Err(NetError::CommandFailed {
                    cmd: line,
                    stderr: "RTNETLINK answers: Permission denied".into(),
                });
            }
            Ok(())
        });
        assert!(res2.is_err());
        let rb_start = log2
            .iter()
            .position(|c| c.contains("-6 route replace"))
            .unwrap()
            + 1;
        let rb = &log2[rb_start..];
        assert_eq!(
            rb,
            &[
                "ip -6 rule del fwmark 0x50005732 lookup 120",
                "ip route del local 0.0.0.0/0 dev lo table 120",
                "ip rule del fwmark 0x50005732 lookup 120",
                "nft delete table inet passwall_rs",
            ]
        );
    }

    #[test]
    fn nft_preset_matrix_covers_return_chn_and_gfw_ipv6_in_tproxy_and_redirect() {
        let presets = [
            ("chn_whitelist", "direct", true, "proxy", "proxy"),
            ("gfw", "0", true, "disable", "disable"),
            ("global", "0", false, "proxy", "proxy"),
            ("return_chn", "proxy", false, "disable", "disable"),
        ];

        for way in [TcpProxyWay::Tproxy, TcpProxyWay::Redirect] {
            for (preset_name, chn_list, use_gfw, tcp_mode, udp_mode) in presets {
                for ipv6 in [false, true] {
                    let mut cfg = GlobalConfig::with_defaults();
                    cfg.forwarding.tcp_proxy_way = way;
                    cfg.forwarding.ipv6_tproxy = ipv6;
                    cfg.proxy.preset = preset_name.into();
                    cfg.proxy.chn_list = chn_list.into();
                    cfg.proxy.use_gfw_list = use_gfw;
                    cfg.proxy.tcp_proxy_mode = tcp_mode.into();
                    cfg.proxy.udp_proxy_mode = udp_mode.into();
                    cfg.proxy.client_proxy = true;
                    cfg.proxy.localhost_proxy = true;

                    let script = nft::render_nft_script(&nft::NftRenderInput {
                        config: cfg,
                        redir_port: 1042,
                        dns_redirect_port: 11410,
                        effective_tcp_way: way,
                        vps_ipv4: vec!["1.2.3.4".into()],
                        vps_ipv6: vec![],
                        wan_ipv4: vec![],
                        wan_ipv6: vec![],
                        chnroute_ipv4: vec!["223.5.5.0/24".into()],
                        chnroute_ipv6: vec!["240e::/16".into()],
                        direct_ipv4: vec![],
                        direct_ipv6: vec![],
                        proxy_ipv4: vec![],
                        proxy_ipv6: vec![],
                        block_ipv4: vec![],
                        block_ipv6: vec![],
                        acls: vec![],
                        use_fakedns: false,
                    });

                    // Review 05: return_chn must actively proxy @psw_chn / @psw_chn_dyn in both TProxy and Redirect
                    if preset_name == "return_chn" {
                        assert!(
                            script.contains("ip daddr @psw_chn ip protocol tcp"),
                            "return_chn ({way:?}, ipv6={ipv6}) missing IPv4 TCP @psw_chn rule"
                        );
                        assert!(
                            script.contains("ip daddr @psw_chn_dyn ip protocol tcp"),
                            "return_chn ({way:?}, ipv6={ipv6}) missing IPv4 TCP @psw_chn_dyn rule"
                        );
                        assert!(
                            script.contains("ip daddr @psw_chn ip protocol udp"),
                            "return_chn ({way:?}, ipv6={ipv6}) missing IPv4 UDP @psw_chn rule"
                        );
                        if ipv6 {
                            assert!(
                                script.contains("ip6 daddr @psw_chn6 meta nfproto ipv6 meta l4proto tcp"),
                                "return_chn ({way:?}, ipv6=true) missing IPv6 TCP @psw_chn6 rule"
                            );
                            assert!(
                                script.contains("ip6 daddr @psw_chn6 meta nfproto ipv6 meta l4proto udp"),
                                "return_chn ({way:?}, ipv6=true) missing IPv6 UDP @psw_chn6 rule"
                            );
                        }
                    }

                    // Review 06: gfw preset with ipv6_tproxy=true must match @psw_gfw6 for IPv6 TCP & UDP
                    if preset_name == "gfw" && ipv6 {
                        assert!(
                            script.contains("ip6 daddr @psw_gfw6 meta nfproto ipv6 meta l4proto tcp"),
                            "gfw ({way:?}, ipv6=true) missing IPv6 TCP @psw_gfw6 rule"
                        );
                        assert!(
                            script.contains("ip6 daddr @psw_gfw6 meta nfproto ipv6 meta l4proto udp"),
                            "gfw ({way:?}, ipv6=true) missing IPv6 UDP @psw_gfw6 rule"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn dnsmasq_shunt_writes_server_and_nftset_rules() {
        let base = std::env::temp_dir().join(format!("pw_net_dm_shunt_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let gfw = base.join("gfw.txt");
        let chn = base.join("chn.txt");
        std::fs::write(&gfw, "google.com\n# comment\ngithub.com\n").unwrap();
        std::fs::write(&chn, "baidu.com\nqq.com\n").unwrap();

        let mut cfg = GlobalConfig::with_defaults();
        cfg.dns.filter_proxy_ipv6 = false;
        let conf_dir = base.join("dnsmasq.d");
        let (gc, cc) = dns::write_dnsmasq_shunt_rules(
            &cfg,
            &conf_dir,
            "223.5.5.5",
            15363,
            Some(&gfw),
            Some(&chn),
        )
        .unwrap();
        assert_eq!((gc, cc), (2, 2));
        let gfw_conf = std::fs::read_to_string(conf_dir.join("shunt_gfw.conf")).unwrap();
        assert!(gfw_conf.contains("server=/google.com/127.0.0.1#15363"));
        assert!(gfw_conf.contains("nftset=/google.com/4#inet#passwall_rs#psw_gfw,6#inet#passwall_rs#psw_gfw6"));
        let chn_conf = std::fs::read_to_string(conf_dir.join("shunt_chn.conf")).unwrap();
        assert!(chn_conf.contains("server=/baidu.com/223.5.5.5#53"));
        assert!(chn_conf.contains("nftset=/baidu.com/4#inet#passwall_rs#psw_chn_dyn,6#inet#passwall_rs#psw_chn_dyn6"));

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn teardown_report_retains_failed_items_and_clears_removed_or_absent_items() {
        let applied = nft::AppliedNetwork {
            route_table: 101,
            nft_table_created: true,
            v4_rule_added: true,
            v4_route_added: true,
            v6_rule_added: false,
            v6_route_added: false,
        };

        // Case 1: All three delete commands fail with permission denied -> all retained in remaining!
        let rep_all_fail = nft::teardown_applied_with_runner(&applied, |bin, args| {
            Err(NetError::CommandFailed {
                cmd: format!("{bin} {}", args.join(" ")),
                stderr: "Operation not permitted".into(),
            })
        });
        assert!(!rep_all_fail.is_clean());
        assert_eq!(rep_all_fail.errors.len(), 3);
        assert_eq!(rep_all_fail.remaining, applied);

        // Case 2: v4_route confirmed absent, v4_rule cleaned, nft delete fails -> ONLY nft_table retained!
        let rep_partial = nft::teardown_applied_with_runner(&applied, |bin, args| {
            if bin == "ip" && args.first() == Some(&"route") {
                return Err(NetError::CommandFailed {
                    cmd: "ip route del".into(),
                    stderr: "RTNETLINK answers: No such process".into(),
                });
            }
            if bin == "nft" {
                return Err(NetError::CommandFailed {
                    cmd: "nft delete table".into(),
                    stderr: "Device or resource busy".into(),
                });
            }
            Ok(())
        });
        assert!(!rep_partial.is_clean());
        assert_eq!(rep_partial.cleaned_count, 1);
        assert_eq!(rep_partial.not_found_count, 1);
        assert!(!rep_partial.remaining.v4_route_added);
        assert!(!rep_partial.remaining.v4_rule_added);
        assert!(rep_partial.remaining.nft_table_created);

        // Case 3: Retry remaining succeeds -> clean!
        let rep_retry = nft::teardown_applied_with_runner(&rep_partial.remaining, |_, _| Ok(()));
        assert!(rep_retry.is_clean());
        assert_eq!(rep_retry.cleaned_count, 1);
    }

    #[test]
    fn load_ip_list_file_rejects_invalid_cidr_prefixes_and_preserves_valid() {
        let path = std::env::temp_dir().join(format!("pw_net_cidr_{}.txt", std::process::id()));
        std::fs::write(
            &path,
            "198.51.100.0/24\n198.51.100.0/99\n198.51.100.1/33\n198.51.100.1/32\n2001:db8::/32\n2001:db8::/129\n2001:db8::1/128\n",
        )
        .unwrap();
        let v4 = nft::load_ip_list_file(&path, false);
        assert_eq!(v4, vec!["198.51.100.0/24", "198.51.100.1/32"]);
        let v6 = nft::load_ip_list_file(&path, true);
        assert_eq!(v6, vec!["2001:db8::/32", "2001:db8::1/128"]);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn return_chn_respects_manual_direct_dyn_and_gfw_off_keeps_manual_proxy_dyn() {
        let mut cfg = GlobalConfig::with_defaults();
        cfg.forwarding.tcp_proxy_way = TcpProxyWay::Tproxy;
        cfg.forwarding.ipv6_tproxy = true;
        cfg.proxy.chn_list = "proxy".into();
        cfg.proxy.use_gfw_list = false;
        cfg.proxy.use_direct_list = true;
        cfg.proxy.use_proxy_list = true;
        cfg.proxy.tcp_proxy_mode = "disable".into();
        cfg.proxy.udp_proxy_mode = "disable".into();

        let script = nft::render_nft_script(&nft::NftRenderInput {
            config: cfg,
            redir_port: 1042,
            dns_redirect_port: 11410,
            effective_tcp_way: TcpProxyWay::Tproxy,
            vps_ipv4: vec![],
            vps_ipv6: vec![],
            wan_ipv4: vec![],
            wan_ipv6: vec![],
            chnroute_ipv4: vec!["223.5.5.0/24".into()],
            chnroute_ipv6: vec![],
            direct_ipv4: vec![],
            direct_ipv6: vec![],
            proxy_ipv4: vec![],
            proxy_ipv6: vec![],
            block_ipv4: vec![],
            block_ipv6: vec![],
            acls: vec![],
            use_fakedns: false,
        });

        let direct_pos = script.find("ip daddr @psw_direct_dyn return").unwrap();
        let chn_proxy_pos = script.find("ip daddr @psw_chn_dyn ip protocol tcp").unwrap();
        assert!(
            direct_pos < chn_proxy_pos,
            "manual direct_dyn return MUST precede return_chn @psw_chn_dyn proxy rule"
        );
        assert!(
            script.contains("ip daddr @psw_proxy_dyn ip protocol tcp"),
            "manual proxy_dyn must stay active even when use_gfw_list=false"
        );
        assert!(
            script.contains("ip6 daddr @psw_proxy_dyn6 meta nfproto ipv6 meta l4proto tcp"),
            "manual IPv6 proxy_dyn6 must stay active even when use_gfw_list=false"
        );
    }

    #[test]
    fn ipv6_dns_normalization_does_not_truncate_bare_ipv6() {
        assert_eq!(dns::normalize_dns_addr("2001:db8::53"), "2001:db8::53#53");
        assert_eq!(dns::normalize_dns_addr("[2001:db8::53]:5353"), "2001:db8::53#5353");
        assert_eq!(dns::normalize_dns_addr("2001:db8::53#5353"), "2001:db8::53#5353");
        assert_eq!(dns::normalize_dns_addr("223.5.5.5"), "223.5.5.5#53");
        assert_eq!(dns::normalize_dns_addr("8.8.8.8:853"), "8.8.8.8#853");

        let mut cfg = GlobalConfig::with_defaults();
        cfg.dns.direct_mode = String::new();
        cfg.dns.direct_dns = "2001:db8::53".into();
        assert_eq!(dns::detect_local_dns(&cfg), "2001:db8::53");
    }

    #[test]
    fn ipv6_acl_and_fakedns_emit_valid_protocol_family_rules() {
        let mut cfg = GlobalConfig::with_defaults();
        cfg.acl_enable = true;
        cfg.forwarding.tcp_proxy_way = TcpProxyWay::Tproxy;
        cfg.forwarding.ipv6_tproxy = true;
        let script = nft::render_nft_script(&nft::NftRenderInput {
            config: cfg,
            redir_port: 1042,
            dns_redirect_port: 11410,
            effective_tcp_way: TcpProxyWay::Tproxy,
            vps_ipv4: vec![],
            vps_ipv6: vec![],
            wan_ipv4: vec![],
            wan_ipv6: vec![],
            chnroute_ipv4: vec![],
            chnroute_ipv6: vec![],
            direct_ipv4: vec![],
            direct_ipv6: vec![],
            proxy_ipv4: vec![],
            proxy_ipv6: vec![],
            block_ipv4: vec![],
            block_ipv6: vec![],
            acls: vec![
                AclRule {
                    id: "v6_global".into(),
                    enabled: true,
                    sources: vec!["fd00::10".into(), "192.168.1.0/99".into()],
                    mode: "global".into(),
                    ..Default::default()
                },
                AclRule {
                    id: "mac_gfw".into(),
                    enabled: true,
                    sources: vec!["AA:BB:CC:DD:EE:FF".into()],
                    mode: "gfwlist".into(),
                    ..Default::default()
                },
            ],
            use_fakedns: true,
        });

        // IPv6 source must NEVER be combined with IPv4 `ip protocol` or `ip daddr`
        assert!(!script.contains("ip6 saddr fd00::10 ip "));
        assert!(script.contains("ip6 saddr fd00::10 meta nfproto ipv6 meta l4proto tcp"));
        // Malformed CIDR /99 in ACL must be dropped
        assert!(!script.contains("192.168.1.0/99"));
        // FakeDNS must cover IPv6 range 2001:2::/48 and gfwlist ACL
        assert!(script.contains("ip6 daddr 2001:2::/48 meta nfproto ipv6 meta l4proto tcp"));
        assert!(script.contains("ether saddr aa:bb:cc:dd:ee:ff ip daddr 198.18.0.0/16"));
    }

    #[test]
    fn udp_proxy_drop_comes_after_dynamic_chn_bypass_and_apply_preserves_failed_rollback() {
        // Issue 15: udp_proxy_drop_ports must execute AFTER `@psw_chn_dyn return`
        let mut cfg = GlobalConfig::with_defaults();
        cfg.proxy.chn_list = "direct".into();
        cfg.forwarding.udp_proxy_drop_ports = "443".into();
        let script = nft::render_nft_script(&nft::NftRenderInput {
            config: cfg,
            redir_port: 1042,
            dns_redirect_port: 11410,
            effective_tcp_way: TcpProxyWay::Tproxy,
            vps_ipv4: vec![],
            vps_ipv6: vec![],
            wan_ipv4: vec![],
            wan_ipv6: vec![],
            chnroute_ipv4: vec!["223.5.5.0/24".into()],
            chnroute_ipv6: vec![],
            direct_ipv4: vec![],
            direct_ipv6: vec![],
            proxy_ipv4: vec![],
            proxy_ipv6: vec![],
            block_ipv4: vec![],
            block_ipv6: vec![],
            acls: vec![],
            use_fakedns: false,
        });
        let chn_dyn_pos = script.find("ip daddr @psw_chn_dyn return").unwrap();
        let udp_drop_pos = script.find("ip protocol udp udp dport { 443 } drop").unwrap();
        assert!(
            chn_dyn_pos < udp_drop_pos,
            "udp proxy drop must occur AFTER @psw_chn_dyn bypass"
        );
        assert!(
            !script.contains("meta nfproto ipv6 meta l4proto udp udp dport { 443 } drop"),
            "IPv6 UDP/443 must NOT be dropped when ipv6_tproxy=false"
        );

        // Issue 09: When apply fails AND rollback delete also fails, error preserves `remaining`
        let dummy = std::path::Path::new("/tmp/test.nft");
        let err = nft::apply_nft_with_runner(dummy, false, 120, |bin, args| {
            if bin == "ip" && args.first() == Some(&"route") && args.get(1) == Some(&"replace") {
                return Err(NetError::CommandFailed {
                    cmd: "ip route replace".into(),
                    stderr: "RTNETLINK error".into(),
                });
            }
            if bin == "nft" && args.first() == Some(&"delete") {
                return Err(NetError::CommandFailed {
                    cmd: "nft delete".into(),
                    stderr: "Device busy".into(),
                });
            }
            Ok(())
        })
        .unwrap_err();
        match err {
            NetError::ApplyRollbackIncomplete { remaining, teardown_errors, .. } => {
                assert!(remaining.nft_table_created);
                assert!(!remaining.v4_rule_added);
                assert_eq!(teardown_errors.len(), 1);
            }
            other => panic!("expected ApplyRollbackIncomplete, got: {other:?}"),
        }
    }

    #[test]
    fn manual_ipv6_ip_sets_acl_disable_ports_and_rt_table_aliases_work() {
        // Issue 14 & 18: IPv6 manual sets + ACL explicit `disable` must not inherit global ports
        let mut cfg = GlobalConfig::with_defaults();
        cfg.acl_enable = true;
        cfg.forwarding.ipv6_tproxy = true;
        cfg.proxy.use_block_list = true;
        cfg.proxy.use_direct_list = true;
        cfg.proxy.use_proxy_list = true;
        let script = nft::render_nft_script(&nft::NftRenderInput {
            config: cfg,
            redir_port: 1042,
            dns_redirect_port: 11410,
            effective_tcp_way: TcpProxyWay::Tproxy,
            vps_ipv4: vec![],
            vps_ipv6: vec![],
            wan_ipv4: vec![],
            wan_ipv6: vec![],
            chnroute_ipv4: vec![],
            chnroute_ipv6: vec![],
            direct_ipv4: vec![],
            direct_ipv6: vec!["2001:db8:1::1/128".into()],
            proxy_ipv4: vec![],
            proxy_ipv6: vec!["2001:db8:2::1/128".into()],
            block_ipv4: vec![],
            block_ipv6: vec!["2001:db8:3::1/128".into()],
            acls: vec![AclRule {
                id: "no_udp_dev".into(),
                enabled: true,
                sources: vec!["192.168.1.77".into()],
                mode: "global".into(),
                udp_redir_ports: Some("disable".into()),
                ..Default::default()
            }],
            use_fakedns: false,
        });
        assert!(script.contains("ip6 daddr @psw_block6 drop"));
        assert!(script.contains("ip6 daddr @psw_direct6 return"));
        assert!(script.contains("ip6 daddr @psw_proxy6 meta nfproto ipv6 meta l4proto tcp"));
        assert!(script.contains("ip saddr 192.168.1.77 ip protocol tcp"));
        assert!(!script.contains("ip saddr 192.168.1.77 ip protocol udp"));

        // Issue 19: rt_tables symbolic alias matching
        let aliases = conflict::parse_rt_table_aliases(101, "255 local\n101 vpn\n");
        assert_eq!(aliases, vec!["vpn"]);
        let found = conflict::find_foreign_route_table_conflicts_with_aliases(
            101,
            &aliases,
            "1000:\tfrom 192.168.1.0/24 lookup vpn\n",
            "",
            "",
            "",
        );
        assert_eq!(found.len(), 1);
        assert!(found[0].contains("lookup vpn"));
    }
}
