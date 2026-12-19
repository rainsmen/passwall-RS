use pw_core::{CoreRunRequest, ProtoProxyRequest, adapter_for};
use pw_model::*;
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::Command;

const WG_PRIV: &str = "KL6DAAkh3Ryeb5J+nZzRpgEa/nxeTyOq6IY/6hCASnI=";
const WG_PUB: &str = "BQyKkWmudnOmOA2c/J38o6ZYCyV1wdtHagNKfmXssGw=";
const REALITY_PUB: &str = "TPMsJpTd7BJ-mfp7k8Ekcvg-IZFgrC1Udg9xxz_LCF8";
const ECDSA_PRIV: &str = "MHcCAQEEIFovvNIwp/jBq/QET6SkehulYkEOTxUvoiGrIM2TyS7YoAoGCCqGSM49AwEHoUQDQgAEg3vMuM5J8e7vYxVFum2KLSc6GueCvrvRL8O1NbTUyciBgzF4IfGQkYhfxA4yfhIYvtYHiH7KHiknPWcZK18h4A==";
const ECDSA_PUB: &str = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEg3vMuM5J8e7vYxVFum2KLSc6GueCvrvRL8O1NbTUyciBgzF4IfGQkYhfxA4yfhIYvtYHiH7KHiknPWcZK18h4A==";

fn locate_core_bin(env_var: &str, rel_from_manifest: &[&str], bin_names: &[&str]) -> Option<PathBuf> {
    if let Ok(val) = std::env::var(env_var) {
        let p = PathBuf::from(val.trim());
        if !p.as_os_str().is_empty() && p.exists() {
            return Some(p);
        }
    }
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    for rel in rel_from_manifest {
        let p = manifest_dir.join(rel);
        if p.exists() {
            return Some(p);
        }
    }
    if let Ok(path_env) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path_env) {
            for name in bin_names {
                let p = dir.join(name);
                if p.exists() {
                    return Some(p);
                }
            }
        }
    }
    None
}

fn require_core_check() -> bool {
    matches!(
        std::env::var("PW_REQUIRE_CORE_CHECK").as_deref(),
        Ok("1") | Ok("true") | Ok("TRUE")
    )
}

fn tachyon_check(name: &str, json_text: &str) {
    let dir = std::env::temp_dir().join("pw_core_rust_tests");
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join(format!("{name}.json"));
    std::fs::write(&path, json_text).unwrap();
    let Some(bin) = locate_core_bin(
        "PW_TACHYON_BIN",
        &["../../../.tools/tachyon-bin/tachyon-core"],
        &["tachyon-core"],
    ) else {
        if require_core_check() {
            panic!("PW_REQUIRE_CORE_CHECK=1 set, but tachyon-core binary not found (set PW_TACHYON_BIN)");
        }
        eprintln!("[SKIP] tachyon-core binary not found; skipped native check for {name} (set PW_TACHYON_BIN or PW_REQUIRE_CORE_CHECK=1)");
        return;
    };
    let out = Command::new(&bin)
        .args(["check", "-c", path.to_str().unwrap()])
        .output()
        .expect("run tachyon-core check");
    assert!(
        out.status.success(),
        "tachyon-core check failed for {name}:\nstdout: {}\nstderr: {}\nconfig:\n{json_text}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

fn sample_snapshot() -> StoreSnapshot {
    let mut snap = StoreSnapshot {
        config: GlobalConfig::with_defaults(),
        ..Default::default()
    };

    snap.nodes.push(Node {
        id: "n_vless_reality".into(),
        remarks: "VLESS-Reality".into(),
        core_type: CoreType::Tachyon,
        protocol: Protocol::Vless,
        address: "1.2.3.4".into(),
        port: 443,
        uuid: Some("11111111-1111-1111-1111-111111111111".into()),
        flow: Some("xtls-rprx-vision".into()),
        tls: Some(TlsConfig {
            enabled: true,
            server_name: Some("www.cloudflare.com".into()),
            utls: true,
            fingerprint: Some("chrome".into()),
            reality: Some(RealityConfig {
                public_key: REALITY_PUB.into(),
                short_id: Some("abcd1234".into()),
                spider_x: None,
                support_x25519mlkem768: true,
            }),
            ..Default::default()
        }),
        ..Default::default()
    });

    snap.nodes.push(Node {
        id: "n_vless_xhttp".into(),
        remarks: "VLESS-XHTTP".into(),
        core_type: CoreType::Tachyon,
        protocol: Protocol::Vless,
        address: "xhttp.example.com".into(),
        port: 443,
        uuid: Some("22222222-2222-2222-2222-222222222222".into()),
        tls: Some(TlsConfig {
            enabled: true,
            server_name: Some("xhttp.example.com".into()),
            utls: true,
            fingerprint: Some("firefox".into()),
            ..Default::default()
        }),
        transport: Some(TransportConfig::Xhttp {
            host: Some("xhttp.example.com".into()),
            path: Some("/xhttp".into()),
            mode: Some("auto".into()),
            padding_bytes: Some("100-1000".into()),
            no_grpc_header: true,
            extra_json: None,
            xmux: Some(XmuxConfig {
                max_concurrency: Some("16-32".into()),
                c_max_reuse_times: Some("64".into()),
                h_keep_alive_period: Some(30),
                ..Default::default()
            }),
        }),
        ..Default::default()
    });

    snap.nodes.push(Node {
        id: "n_vmess_ws".into(),
        remarks: "VMess-WS".into(),
        core_type: CoreType::Tachyon,
        protocol: Protocol::Vmess,
        address: "vmess.example.com".into(),
        port: 443,
        uuid: Some("33333333-3333-3333-3333-333333333333".into()),
        security: Some("auto".into()),
        tls: Some(TlsConfig {
            enabled: true,
            server_name: Some("vmess.example.com".into()),
            ..Default::default()
        }),
        transport: Some(TransportConfig::Ws {
            host: Some("vmess.example.com".into()),
            path: Some("/ws?ed=2048".into()),
            max_early_data: None,
            early_data_header_name: None,
        }),
        ..Default::default()
    });

    snap.nodes.push(Node {
        id: "n_trojan_grpc".into(),
        remarks: "Trojan-gRPC".into(),
        core_type: CoreType::Tachyon,
        protocol: Protocol::Trojan,
        address: "trojan.example.com".into(),
        port: 443,
        password: Some("secret".into()),
        tls: Some(TlsConfig {
            enabled: true,
            server_name: Some("trojan.example.com".into()),
            alpn: vec!["h2".into()],
            ..Default::default()
        }),
        transport: Some(TransportConfig::Grpc {
            service_name: "svc".into(),
            idle_timeout: Some("15".into()),
            ping_timeout: Some("10".into()),
            permit_without_stream: true,
        }),
        ..Default::default()
    });

    snap.nodes.push(Node {
        id: "n_ss_stls".into(),
        remarks: "SS-ShadowTLS".into(),
        core_type: CoreType::Tachyon,
        protocol: Protocol::Shadowsocks,
        address: "5.6.7.8".into(),
        port: 443,
        method: Some("2022-blake3-aes-128-gcm".into()),
        password: Some("AAAAAAAAAAAAAAAAAAAAAA==".into()),
        uot: true,
        shadowtls: Some(ShadowTlsConfig {
            version: 3,
            password: Some("stls-pw".into()),
            server_name: Some("www.bing.com".into()),
            utls: true,
            fingerprint: Some("chrome".into()),
        }),
        ..Default::default()
    });

    snap.nodes.push(Node {
        id: "n_hy2".into(),
        remarks: "HY2-Gecko".into(),
        core_type: CoreType::Tachyon,
        protocol: Protocol::Hysteria2,
        address: "hy2.example.com".into(),
        port: 443,
        password: Some("hy2pw".into()),
        tls: Some(TlsConfig {
            enabled: true,
            server_name: Some("hy2.example.com".into()),
            insecure: true,
            ..Default::default()
        }),
        hysteria2: Some(Hysteria2Config {
            hop_ports: Some("20000-30000".into()),
            hop_interval: Some("20-40".into()),
            up_mbps: Some(50),
            down_mbps: Some(200),
            obfs_type: Some("gecko".into()),
            obfs_password: Some("obfspw".into()),
            gecko_min_packet_size: Some(512),
            gecko_max_packet_size: Some(1200),
            idle_timeout: Some(30),
            keep_alive_period: Some(10),
            ..Default::default()
        }),
        ..Default::default()
    });

    snap.nodes.push(Node {
        id: "n_tuic".into(),
        remarks: "TUIC".into(),
        core_type: CoreType::Tachyon,
        protocol: Protocol::Tuic,
        address: "tuic.example.com".into(),
        port: 8443,
        uuid: Some("44444444-4444-4444-4444-444444444444".into()),
        password: Some("tuicpw".into()),
        tls: Some(TlsConfig {
            enabled: true,
            server_name: Some("tuic.example.com".into()),
            ..Default::default()
        }),
        tuic: Some(TuicConfig {
            congestion_control: Some("bbr".into()),
            udp_relay_mode: Some("native".into()),
            zero_rtt_handshake: true,
            heartbeat_secs: Some(10),
            alpn: vec!["h3".into()],
        }),
        ..Default::default()
    });

    snap.nodes.push(Node {
        id: "n_anytls".into(),
        remarks: "AnyTLS".into(),
        core_type: CoreType::Tachyon,
        protocol: Protocol::Anytls,
        address: "anytls.example.com".into(),
        port: 443,
        password: Some("anypw".into()),
        tls: Some(TlsConfig {
            enabled: true,
            server_name: Some("anytls.example.com".into()),
            utls: true,
            fingerprint: Some("chrome".into()),
            ..Default::default()
        }),
        ..Default::default()
    });

    snap.nodes.push(Node {
        id: "n_naive".into(),
        remarks: "Naive".into(),
        core_type: CoreType::Tachyon,
        protocol: Protocol::Naive,
        address: "naive.example.com".into(),
        port: 443,
        username: Some("alice".into()),
        password: Some("secret".into()),
        uot: true,
        tls: Some(TlsConfig {
            enabled: true,
            server_name: Some("naive.example.com".into()),
            insecure: true,     // Must be stripped by TachyonAdapter
            disable_sni: true,  // Must be stripped by TachyonAdapter
            ..Default::default()
        }),
        naive: Some(NaiveConfig {
            insecure_concurrency: 2,
            quic: true,
            congestion_control: Some("bbr".into()),
        }),
        ..Default::default()
    });

    snap.nodes.push(Node {
        id: "n_awg".into(),
        remarks: "AmneziaWG".into(),
        core_type: CoreType::Tachyon,
        protocol: Protocol::Amneziawg,
        address: "9.9.9.9".into(),
        port: 51820,
        wireguard: Some(WireguardConfig {
            local_address: vec!["10.8.0.2/32".into()],
            private_key: WG_PRIV.into(),
            peer_public_key: WG_PUB.into(),
            mtu: Some(1280),
            keep_alive: Some(25),
            amnezia: Some(AmneziaWgConfig {
                jc: Some(4),
                jmin: Some(40),
                jmax: Some(70),
                s1: Some(25),
                s2: Some(35),
                h1: Some("100000-200000".into()),
                h2: Some("300000-400000".into()),
                h3: Some("500000-600000".into()),
                h4: Some("700000-800000".into()),
                ..Default::default()
            }),
            ..Default::default()
        }),
        ..Default::default()
    });

    snap.nodes.push(Node {
        id: "n_masque".into(),
        remarks: "MASQUE-WARP".into(),
        core_type: CoreType::Tachyon,
        protocol: Protocol::Masque,
        address: "162.159.198.1".into(),
        port: 443,
        tls: Some(TlsConfig {
            enabled: true,
            server_name: Some("consumer-masque.cloudflareclient.com".into()),
            ..Default::default()
        }),
        masque: Some(MasqueConfig {
            profile: Some("cloudflare".into()),
            vhttp: Some("auto".into()),
            private_key: Some(ECDSA_PRIV.into()),
            public_key: Some(ECDSA_PUB.into()),
            ip: Some("172.16.0.2/32".into()),
            ipv6: Some("2606:4700:110::2/128".into()),
            mtu: Some(1280),
            ..Default::default()
        }),
        ..Default::default()
    });

    snap.nodes.push(Node {
        id: "n_urltest".into(),
        remarks: "AutoBest".into(),
        core_type: CoreType::Tachyon,
        protocol: Protocol::UrlTest,
        urltest: Some(UrlTestConfig {
            nodes: vec!["n_vless_reality".into(), "n_hy2".into(), "n_anytls".into()],
            ..Default::default()
        }),
        ..Default::default()
    });

    let mut shunt_map = BTreeMap::new();
    shunt_map.insert("r_direct".into(), ShuntRuleTarget { target: "_direct".into(), proxy_tag: None, fakedns: false });
    shunt_map.insert("r_proxy".into(), ShuntRuleTarget { target: "n_vless_xhttp".into(), proxy_tag: None, fakedns: true });
    snap.nodes.push(Node {
        id: "n_shunt".into(),
        remarks: "MainShunt".into(),
        core_type: CoreType::Tachyon,
        protocol: Protocol::Shunt,
        shunt: Some(ShuntConfig {
            default_node: "n_urltest".into(),
            fakedns: true,
            default_fakedns: true,
            rules: shunt_map,
            ..Default::default()
        }),
        ..Default::default()
    });

    snap.shunt_rules.push(ShuntRule {
        id: "r_direct".into(),
        remarks: "Direct".into(),
        domain_list: vec!["domain:cn".into(), "full:localhost".into()],
        ip_list: vec!["geoip:private".into(), "223.5.5.5/32".into()],
        ..Default::default()
    });
    snap.shunt_rules.push(ShuntRule {
        id: "r_proxy".into(),
        remarks: "Proxy".into(),
        domain_list: vec!["domain:openai.com".into()],
        ..Default::default()
    });

    snap
}

#[test]
fn tachyon_all_protocols_and_shunt_pass_real_check() {
    let snap = sample_snapshot();
    let adapter = adapter_for(CoreType::Tachyon);

    for nid in [
        "n_vless_reality",
        "n_vless_xhttp",
        "n_vmess_ws",
        "n_trojan_grpc",
        "n_ss_stls",
        "n_hy2",
        "n_tuic",
        "n_anytls",
        "n_naive",
        "n_awg",
        "n_masque",
        "n_urltest",
    ] {
        let req = CoreRunRequest {
            flag: nid.into(),
            node_id: Some(nid.into()),
            redir_port: Some(1042),
            tcp_proxy_way: TcpProxyWay::Tproxy,
            local_socks_address: Some("127.0.0.1".into()),
            local_socks_port: Some(1070),
            ..Default::default()
        };
        let generated = adapter.generate_config(&req, &snap).unwrap();
        tachyon_check(&format!("rust_{nid}"), &generated.config_text);
    }

    // Shunt + embedded DoH + FakeDNS
    let shunt_req = CoreRunRequest {
        flag: "shunt".into(),
        node_id: Some("n_shunt".into()),
        redir_port: Some(1042),
        tcp_proxy_way: TcpProxyWay::Tproxy,
        local_socks_address: Some("127.0.0.1".into()),
        local_socks_port: Some(1070),
        dns_listen_port: Some(15363),
        direct_dns_udp: Some(("223.5.5.5".into(), 53)),
        direct_dns_strategy: "UseIPv4".into(),
        remote_dns_protocol: Some(RemoteDnsProtocol::Doh),
        remote_dns_doh: Some("https://1.1.1.1/dns-query".into()),
        remote_dns_client_ip: Some("1.2.3.0/24".into()),
        remote_rewrite_ttl: 60,
        ..Default::default()
    };
    let generated = adapter.generate_config(&shunt_req, &snap).unwrap();
    tachyon_check("rust_shunt_doh_fakedns", &generated.config_text);

    // Proto proxy config
    let proto_json = adapter
        .generate_proto_config(&ProtoProxyRequest {
            local_socks_address: Some("127.0.0.1".into()),
            local_socks_port: Some(1080),
            local_http_address: Some("127.0.0.1".into()),
            local_http_port: Some(1081),
            server_proto: "socks".into(),
            server_address: "127.0.0.1".into(),
            server_port: 1070,
            ..Default::default()
        })
        .unwrap();
    tachyon_check("rust_proto_proxy", &proto_json);
}

#[test]
fn singbox_and_xray_adapters_emit_valid_json() {
    let snap = sample_snapshot();
    for core in [CoreType::SingBox, CoreType::Xray] {
        let adapter = adapter_for(core);
        let req = CoreRunRequest {
            flag: "test".into(),
            node_id: Some("n_vless_reality".into()),
            redir_port: Some(1042),
            tcp_proxy_way: TcpProxyWay::Redirect,
            local_socks_address: Some("127.0.0.1".into()),
            local_socks_port: Some(1070),
            dns_listen_port: Some(15363),
            remote_dns_protocol: Some(RemoteDnsProtocol::Doh),
            remote_dns_doh: Some("https://1.1.1.1/dns-query".into()),
            ..Default::default()
        };
        let generated = adapter.generate_config(&req, &snap).unwrap();
        let val: serde_json::Value = serde_json::from_str(&generated.config_text).expect("valid JSON");
        assert!(val.get("inbounds").is_some());
        assert!(val.get("outbounds").is_some());

        // Also run native core validation when sing-box / xray binary is available in the environment
        let (env_var, names, label) = match core {
            CoreType::SingBox => ("PW_SINGBOX_BIN", &["sing-box"][..], "sing-box"),
            CoreType::Xray => ("PW_XRAY_BIN", &["xray"][..], "xray"),
            _ => continue,
        };
        if let Some(bin) = locate_core_bin(env_var, &[], names) {
            let dir = std::env::temp_dir().join("pw_core_rust_tests");
            std::fs::create_dir_all(&dir).unwrap();
            let cfg_path = dir.join(format!("rust_native_{label}.json"));
            std::fs::write(&cfg_path, &generated.config_text).unwrap();
            let out = Command::new(&bin)
                .args(adapter.check_args(&cfg_path))
                .output()
                .expect("run native core check");
            assert!(
                out.status.success(),
                "{label} native check failed:\nstdout: {}\nstderr: {}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
        } else if require_core_check() {
            panic!("PW_REQUIRE_CORE_CHECK=1 set, but {label} binary not found (set {env_var})");
        } else {
            eprintln!("[SKIP] {label} binary not found; ran JSON schema check only (set {env_var} for native check)");
        }
    }
}
