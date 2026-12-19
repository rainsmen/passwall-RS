use base64::Engine;
use pw_model::{
    AmneziaWgConfig, CoreType, EchConfig, Hysteria2Config, MasqueConfig, NaiveConfig, Node,
    Protocol, RealityConfig, SubscribeGlobalConfig, Subscription, TlsConfig, TransportConfig,
    TuicConfig, WireguardConfig,
};
use std::collections::BTreeMap;

#[derive(Debug, Clone)]
pub struct InstalledCores {
    pub has_tachyon: bool,
    pub has_singbox: bool,
    pub has_xray: bool,
}

impl InstalledCores {
    pub fn pick_core(
        &self,
        override_val: Option<&str>,
        global_val: Option<&str>,
        priority: &[CoreType],
    ) -> Option<CoreType> {
        let is_avail = |c: CoreType| match c {
            CoreType::Tachyon => self.has_tachyon,
            CoreType::SingBox => self.has_singbox,
            CoreType::Xray => self.has_xray,
            CoreType::Socks => true,
        };
        for cand in [override_val, global_val].into_iter().flatten() {
            if cand != "global" && !cand.is_empty() {
                if let Some(c) = CoreType::parse_loose(cand) {
                    if is_avail(c) {
                        return Some(c);
                    }
                }
            }
        }
        priority.iter().copied().find(|c| is_avail(*c))
    }
}

/// Parse a raw subscription payload (Base64 URI list, plain URI list, or Clash YAML proxies)
/// into `Node` entries.
pub const MAX_PARSED_NODES_PER_SUB: usize = 5000;

/// Parse a raw subscription payload (Base64 / plain URI list / Clash YAML) into normalized `Node`s.
/// Returns `Err` instead of silently truncating if the payload yields more than
/// `MAX_PARSED_NODES_PER_SUB` nodes, so a truncated result can never wipe active tail nodes.
pub fn parse_subscription_payload_bounded(
    raw: &str,
    group: &str,
    add_mode: u8,
    global_sub: &SubscribeGlobalConfig,
    sub: Option<&Subscription>,
    cores: &InstalledCores,
) -> Result<Vec<Node>, crate::SubError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }

    let decoded = if trimmed.contains("://") || trimmed.starts_with("proxies:") || trimmed.contains("\nproxies:") {
        trimmed.to_string()
    } else {
        decode_b64_loose(trimmed).unwrap_or_else(|| trimmed.to_string())
    };

    let mut nodes = Vec::new();
    if decoded.contains("proxies:") && !decoded.lines().next().unwrap_or("").contains("://") {
        // Lightweight Clash YAML `proxies:` block support
        for uri in extract_clash_proxies_to_uris(&decoded) {
            if let Some(n) = parse_single_uri(&uri, group, add_mode, global_sub, sub, cores) {
                if !is_filtered_out(&n.remarks, global_sub, sub) {
                    if nodes.len() >= MAX_PARSED_NODES_PER_SUB {
                        return Err(crate::SubError::Invalid(format!(
                            "subscription exceeded maximum node limit ({MAX_PARSED_NODES_PER_SUB}); refusing to commit truncated node list"
                        )));
                    }
                    nodes.push(n);
                }
            }
        }
    } else {
        for line in decoded.lines() {
            let line = line.trim();
            if line.is_empty() || !line.contains("://") {
                continue;
            }
            if let Some(n) = parse_single_uri(line, group, add_mode, global_sub, sub, cores) {
                if !is_filtered_out(&n.remarks, global_sub, sub) {
                    if nodes.len() >= MAX_PARSED_NODES_PER_SUB {
                        return Err(crate::SubError::Invalid(format!(
                            "subscription exceeded maximum node limit ({MAX_PARSED_NODES_PER_SUB}); refusing to commit truncated node list"
                        )));
                    }
                    nodes.push(n);
                }
            }
        }
    }

    let sub_id = sub.map(|s| s.id.clone()).filter(|id| !id.is_empty());
    let scope = sub_id.as_deref().unwrap_or(group);
    assign_stable_node_ids(&mut nodes, scope, sub_id.as_deref());
    Ok(nodes)
}

/// Convenience wrapper for URI parsing (keeps existing tests/manual import compatible).
pub fn parse_subscription_payload(
    raw: &str,
    group: &str,
    add_mode: u8,
    global_sub: &SubscribeGlobalConfig,
    sub: Option<&Subscription>,
    cores: &InstalledCores,
) -> Vec<Node> {
    parse_subscription_payload_bounded(raw, group, add_mode, global_sub, sub, cores)
        .unwrap_or_default()
}

pub fn parse_single_uri(
    uri: &str,
    group: &str,
    add_mode: u8,
    global_sub: &SubscribeGlobalConfig,
    sub: Option<&Subscription>,
    cores: &InstalledCores,
) -> Option<Node> {
    let (scheme_raw, rest) = uri.trim().split_once("://")?;
    let scheme = scheme_raw.to_ascii_lowercase();
    let allow_insecure_default = sub.and_then(|s| s.allow_insecure).unwrap_or(false);

    match scheme.as_str() {
        "vless" => parse_vless(rest, group, add_mode, global_sub, sub, cores, allow_insecure_default),
        "vmess" => parse_vmess(rest, group, add_mode, global_sub, sub, cores, allow_insecure_default),
        "trojan" => parse_trojan(rest, group, add_mode, global_sub, sub, cores, allow_insecure_default),
        "ss" => parse_ss(rest, group, add_mode, global_sub, sub, cores),
        "hy2" | "hysteria2" => parse_hy2(rest, group, add_mode, global_sub, sub, cores, allow_insecure_default),
        "tuic" => parse_tuic(rest, group, add_mode, global_sub, sub, cores, allow_insecure_default),
        "anytls" => parse_anytls(rest, group, add_mode, global_sub, sub, cores, allow_insecure_default),
        "naive+https" | "naive+quic" => parse_naive(&scheme, rest, group, add_mode, global_sub, sub, cores),
        "wireguard" | "amneziawg" => parse_wireguard(&scheme, rest, group, add_mode, global_sub, sub, cores),
        "masque" => parse_masque(rest, group, add_mode, global_sub, sub, cores, allow_insecure_default),
        "socks" | "socks5" | "socks5h" | "http" | "https" => {
            parse_socks_http(&scheme, rest, group, add_mode, global_sub, sub, cores, allow_insecure_default)
        }
        _ => None,
    }
}

fn parse_vless(
    rest: &str,
    group: &str,
    add_mode: u8,
    g: &SubscribeGlobalConfig,
    sub: Option<&Subscription>,
    cores: &InstalledCores,
    default_insecure: bool,
) -> Option<Node> {
    let (main, hash) = split_fragment(rest);
    let (authority, query) = split_query(main);
    let (uuid, host_port) = authority.split_once('@')?;
    let (address, port) = parse_host_port(host_port, 443)?;
    let params = parse_query(query);
    let tr_type = params.get("type").map(|s| s.to_ascii_lowercase()).unwrap_or_else(|| "tcp".into());

    let mut core = cores.pick_core(
        sub.and_then(|s| s.vless_type.as_deref()),
        g.vless_type.as_deref(),
        &[CoreType::Xray, CoreType::SingBox, CoreType::Tachyon],
    )?;
    if tr_type == "xhttp" && core == CoreType::SingBox {
        core = if cores.has_xray {
            CoreType::Xray
        } else if cores.has_tachyon {
            CoreType::Tachyon
        } else {
            return None;
        };
    }

    let security = params.get("security").map(|s| s.as_str()).unwrap_or("");
    let tls = if security == "tls" || security == "reality" {
        Some(build_tls_from_params(&params, security == "reality", default_insecure))
    } else {
        None
    };

    Some(Node {
        remarks: non_empty_or(url_decode(hash), format!("{address}:{port}")),
        group: group.into(),
        add_mode,
        core_type: core,
        protocol: Protocol::Vless,
        address,
        port,
        uuid: Some(url_decode(uuid)),
        flow: params.get("flow").cloned().filter(|s| !s.is_empty()),
        encryption: params.get("encryption").cloned().filter(|s| !s.is_empty()),
        tls,
        transport: build_transport_from_params(&tr_type, &params),
        ..Default::default()
    })
}

fn parse_vmess(
    rest: &str,
    group: &str,
    add_mode: u8,
    g: &SubscribeGlobalConfig,
    sub: Option<&Subscription>,
    cores: &InstalledCores,
    default_insecure: bool,
) -> Option<Node> {
    let (payload, _) = split_fragment(rest);
    let json_str = decode_b64_loose(payload)?;
    let v: serde_json::Value = serde_json::from_str(&json_str).ok()?;
    let address = v.get("add")?.as_str()?.to_string();
    let port = v
        .get("port")
        .and_then(|p| p.as_u64().or_else(|| p.as_str().and_then(|s| s.parse().ok())))
        .unwrap_or(443) as u16;
    let uuid = v.get("id")?.as_str()?.to_string();
    let net = v.get("net").and_then(|s| s.as_str()).unwrap_or("tcp").to_ascii_lowercase();

    let mut core = cores.pick_core(
        sub.and_then(|s| s.vmess_type.as_deref()),
        g.vmess_type.as_deref(),
        &[CoreType::Xray, CoreType::SingBox, CoreType::Tachyon],
    )?;
    if net == "xhttp" && core == CoreType::SingBox && cores.has_tachyon {
        core = CoreType::Tachyon;
    }

    let mut params = BTreeMap::new();
    if let Some(h) = v.get("host").and_then(|s| s.as_str()) { params.insert("host".into(), h.into()); }
    if let Some(p) = v.get("path").and_then(|s| s.as_str()) { params.insert("path".into(), p.into()); }
    if let Some(sni) = v.get("sni").and_then(|s| s.as_str()) { params.insert("sni".into(), sni.into()); }
    if let Some(fp) = v.get("fp").and_then(|s| s.as_str()) { params.insert("fp".into(), fp.into()); }
    if let Some(alpn) = v.get("alpn").and_then(|s| s.as_str()) { params.insert("alpn".into(), alpn.into()); }

    let tls_val = v.get("tls").and_then(|s| s.as_str()).unwrap_or("");
    let tls = if tls_val == "tls" || tls_val == "1" {
        Some(build_tls_from_params(&params, false, default_insecure))
    } else {
        None
    };

    Some(Node {
        remarks: v
            .get("ps")
            .and_then(|s| s.as_str())
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| format!("{address}:{port}")),
        group: group.into(),
        add_mode,
        core_type: core,
        protocol: Protocol::Vmess,
        address,
        port,
        uuid: Some(uuid),
        security: v
            .get("scy")
            .or_else(|| v.get("security"))
            .and_then(|s| s.as_str())
            .map(str::to_string),
        alter_id: v
            .get("aid")
            .and_then(|a| a.as_u64().or_else(|| a.as_str().and_then(|s| s.parse().ok())))
            .map(|n| n as u16),
        tls,
        transport: build_transport_from_params(&net, &params),
        ..Default::default()
    })
}

fn parse_trojan(
    rest: &str,
    group: &str,
    add_mode: u8,
    g: &SubscribeGlobalConfig,
    sub: Option<&Subscription>,
    cores: &InstalledCores,
    default_insecure: bool,
) -> Option<Node> {
    let (main, hash) = split_fragment(rest);
    let (authority, query) = split_query(main);
    let (password, host_port) = authority.split_once('@')?;
    let (address, port) = parse_host_port(host_port, 443)?;
    let params = parse_query(query);
    let tr_type = params.get("type").map(|s| s.to_ascii_lowercase()).unwrap_or_else(|| "tcp".into());

    let mut core = cores.pick_core(
        sub.and_then(|s| s.trojan_type.as_deref()),
        g.trojan_type.as_deref(),
        &[CoreType::SingBox, CoreType::Xray, CoreType::Tachyon],
    )?;
    if tr_type == "xhttp" && core == CoreType::SingBox && cores.has_tachyon {
        core = CoreType::Tachyon;
    }

    let security = params.get("security").map(|s| s.as_str()).unwrap_or("tls");
    let tls = if security == "tls" || security == "reality" {
        Some(build_tls_from_params(&params, security == "reality", default_insecure))
    } else {
        None
    };

    Some(Node {
        remarks: non_empty_or(url_decode(hash), format!("{address}:{port}")),
        group: group.into(),
        add_mode,
        core_type: core,
        protocol: Protocol::Trojan,
        address,
        port,
        password: Some(url_decode(password)),
        tls,
        transport: build_transport_from_params(&tr_type, &params),
        ..Default::default()
    })
}

fn parse_ss(
    rest: &str,
    group: &str,
    add_mode: u8,
    g: &SubscribeGlobalConfig,
    sub: Option<&Subscription>,
    cores: &InstalledCores,
) -> Option<Node> {
    let (main, hash) = split_fragment(rest);
    let (authority_raw, query) = split_query(main);
    let authority = authority_raw.trim_end_matches('/');
    let decoded = if authority.contains('@') {
        authority.to_string()
    } else {
        decode_b64_loose(&url_decode(authority))?
    };
    let (userinfo_raw, host_port) = decoded.rsplit_once('@')?;
    let userinfo = if userinfo_raw.contains(':') {
        url_decode(userinfo_raw)
    } else {
        decode_b64_loose(&url_decode(userinfo_raw)).unwrap_or_else(|| url_decode(userinfo_raw))
    };
    let (method, password) = userinfo.split_once(':')?;
    let (address, port) = parse_host_port(host_port, 443)?;
    let params = parse_query(query);

    let core = cores.pick_core(
        sub.and_then(|s| s.ss_type.as_deref()),
        g.ss_type.as_deref(),
        &[CoreType::SingBox, CoreType::Xray, CoreType::Tachyon],
    )?;

    Some(Node {
        remarks: non_empty_or(url_decode(hash), format!("{address}:{port}")),
        group: group.into(),
        add_mode,
        core_type: core,
        protocol: Protocol::Shadowsocks,
        address,
        port,
        method: Some(method.to_ascii_lowercase()),
        password: Some(password.to_string()),
        uot: params.get("uot").is_some_and(|v| v == "1" || v == "true"),
        ..Default::default()
    })
}

fn parse_hy2(
    rest: &str,
    group: &str,
    add_mode: u8,
    g: &SubscribeGlobalConfig,
    sub: Option<&Subscription>,
    cores: &InstalledCores,
    default_insecure: bool,
) -> Option<Node> {
    let (main, hash) = split_fragment(rest);
    let (authority, query) = split_query(main);
    let (password, host_port) = authority.split_once('@')?;
    let (address, port) = parse_host_port(host_port, 443)?;
    let params = parse_query(query);

    let core = cores.pick_core(
        sub.and_then(|s| s.hysteria2_type.as_deref()),
        g.hysteria2_type.as_deref(),
        &[CoreType::SingBox, CoreType::Xray, CoreType::Tachyon],
    )?;

    let obfs_pw = params.get("obfs-password").or_else(|| params.get("obfs_password")).cloned();
    let obfs_type = if obfs_pw.is_some() {
        Some(params.get("obfs").cloned().unwrap_or_else(|| "salamander".into()))
    } else {
        None
    };

    Some(Node {
        remarks: non_empty_or(url_decode(hash), format!("{address}:{port}")),
        group: group.into(),
        add_mode,
        core_type: core,
        protocol: Protocol::Hysteria2,
        address,
        port,
        password: Some(url_decode(password)),
        tls: Some(build_tls_from_params(&params, false, default_insecure)),
        hysteria2: Some(Hysteria2Config {
            hop_ports: params.get("mport").cloned(),
            hop_interval: params.get("hop-interval").or_else(|| params.get("hopinterval")).cloned(),
            up_mbps: params.get("upmbps").and_then(|v| v.parse().ok()),
            down_mbps: params.get("downmbps").and_then(|v| v.parse().ok()),
            obfs_type,
            obfs_password: obfs_pw,
            ..Default::default()
        }),
        ..Default::default()
    })
}

fn parse_tuic(
    rest: &str,
    group: &str,
    add_mode: u8,
    g: &SubscribeGlobalConfig,
    sub: Option<&Subscription>,
    cores: &InstalledCores,
    default_insecure: bool,
) -> Option<Node> {
    let (main, hash) = split_fragment(rest);
    let (authority, query) = split_query(main);
    let (auth, host_port) = authority.split_once('@')?;
    let auth_dec = url_decode(auth);
    let (uuid, password) = auth_dec.split_once(':')?;
    let (address, port) = parse_host_port(host_port, 443)?;
    let params = parse_query(query);

    let core = cores.pick_core(
        sub.and_then(|s| s.other_type.as_deref()),
        g.other_type.as_deref(),
        &[CoreType::SingBox, CoreType::Tachyon],
    )?;

    Some(Node {
        remarks: non_empty_or(url_decode(hash), format!("{address}:{port}")),
        group: group.into(),
        add_mode,
        core_type: core,
        protocol: Protocol::Tuic,
        address,
        port,
        uuid: Some(uuid.to_string()),
        password: Some(password.to_string()),
        tls: Some(build_tls_from_params(&params, false, default_insecure)),
        tuic: Some(TuicConfig {
            congestion_control: params.get("congestion_control").cloned(),
            udp_relay_mode: params.get("udp_relay_mode").cloned(),
            zero_rtt_handshake: params.get("reduce_rtt").is_some_and(|v| v == "1" || v == "true"),
            heartbeat_secs: Some(3),
            alpn: params
                .get("alpn")
                .map(|a| a.split(',').map(str::to_string).collect())
                .unwrap_or_else(|| vec!["h3".into()]),
        }),
        ..Default::default()
    })
}

fn parse_anytls(
    rest: &str,
    group: &str,
    add_mode: u8,
    g: &SubscribeGlobalConfig,
    sub: Option<&Subscription>,
    cores: &InstalledCores,
    default_insecure: bool,
) -> Option<Node> {
    let (main, hash) = split_fragment(rest);
    let (authority, query) = split_query(main);
    let (password, host_port) = authority.split_once('@')?;
    let (address, port) = parse_host_port(host_port, 443)?;
    let params = parse_query(query);

    let core = cores.pick_core(
        sub.and_then(|s| s.other_type.as_deref()),
        g.other_type.as_deref(),
        &[CoreType::SingBox, CoreType::Tachyon],
    )?;

    Some(Node {
        remarks: non_empty_or(url_decode(hash), format!("{address}:{port}")),
        group: group.into(),
        add_mode,
        core_type: core,
        protocol: Protocol::Anytls,
        address,
        port,
        password: Some(url_decode(password)),
        tls: Some(build_tls_from_params(
            &params,
            params.get("security").map(String::as_str) == Some("reality"),
            default_insecure,
        )),
        ..Default::default()
    })
}

fn parse_naive(
    scheme: &str,
    rest: &str,
    group: &str,
    add_mode: u8,
    g: &SubscribeGlobalConfig,
    sub: Option<&Subscription>,
    cores: &InstalledCores,
) -> Option<Node> {
    let (main, hash) = split_fragment(rest);
    let (authority, query) = split_query(main);
    let (auth, host_port) = authority.split_once('@')?;
    let (user, pass) = match auth.split_once(':') {
        Some((u, p)) => (url_decode(u), url_decode(p)),
        None => (String::new(), url_decode(auth)),
    };
    let (address, port) = parse_host_port(host_port, 443)?;
    let params = parse_query(query);

    let core = cores.pick_core(
        sub.and_then(|s| s.other_type.as_deref()),
        g.other_type.as_deref(),
        &[CoreType::SingBox, CoreType::Tachyon],
    )?;

    Some(Node {
        remarks: non_empty_or(url_decode(hash), format!("{address}:{port}")),
        group: group.into(),
        add_mode,
        core_type: core,
        protocol: Protocol::Naive,
        address,
        port,
        username: Some(user),
        password: Some(pass),
        uot: params.get("uot").is_some_and(|v| v == "1" || v == "true"),
        tls: Some(TlsConfig {
            enabled: true,
            server_name: params.get("sni").cloned(),
            ..Default::default()
        }),
        naive: Some(NaiveConfig {
            insecure_concurrency: params
                .get("insecure-concurrency")
                .and_then(|v| v.parse().ok())
                .unwrap_or(0),
            quic: scheme == "naive+quic",
            congestion_control: params.get("congestion_control").cloned(),
        }),
        ..Default::default()
    })
}

fn parse_wireguard(
    scheme: &str,
    rest: &str,
    group: &str,
    add_mode: u8,
    g: &SubscribeGlobalConfig,
    sub: Option<&Subscription>,
    cores: &InstalledCores,
) -> Option<Node> {
    let (main, hash) = split_fragment(rest);
    let (authority, query) = split_query(main);
    let (priv_key, host_port) = authority.split_once('@')?;
    let (address, port) = parse_host_port(host_port, 51820)?;
    let params = parse_query(query);
    let is_awg = scheme == "amneziawg"
        || ["jc", "jmin", "jmax", "s1", "s2", "h1", "i1", "header_protection_key"]
            .iter()
            .any(|k| params.contains_key(*k));

    let core = if is_awg {
        if cores.has_tachyon {
            CoreType::Tachyon
        } else {
            return None;
        }
    } else {
        cores.pick_core(
            sub.and_then(|s| s.other_type.as_deref()),
            g.other_type.as_deref(),
            &[CoreType::SingBox, CoreType::Xray, CoreType::Tachyon],
        )?
    };

    let local_address: Vec<String> = params
        .get("address")
        .or_else(|| params.get("ip"))
        .map(|s| s.split(',').map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).collect())
        .unwrap_or_default();

    let amnezia = if is_awg {
        Some(AmneziaWgConfig {
            jc: params.get("jc").and_then(|v| v.parse().ok()),
            jmin: params.get("jmin").and_then(|v| v.parse().ok()),
            jmax: params.get("jmax").and_then(|v| v.parse().ok()),
            s1: params.get("s1").and_then(|v| v.parse().ok()),
            s2: params.get("s2").and_then(|v| v.parse().ok()),
            s3: params.get("s3").and_then(|v| v.parse().ok()),
            s4: params.get("s4").and_then(|v| v.parse().ok()),
            h1: params.get("h1").cloned(),
            h2: params.get("h2").cloned(),
            h3: params.get("h3").cloned(),
            h4: params.get("h4").cloned(),
            i1: params.get("i1").cloned(),
            i2: params.get("i2").cloned(),
            i3: params.get("i3").cloned(),
            i4: params.get("i4").cloned(),
            i5: params.get("i5").cloned(),
            header_protection_key: params.get("header_protection_key").cloned(),
        })
    } else {
        None
    };

    Some(Node {
        remarks: non_empty_or(url_decode(hash), format!("{address}:{port}")),
        group: group.into(),
        add_mode,
        core_type: core,
        protocol: if is_awg { Protocol::Amneziawg } else { Protocol::Wireguard },
        address,
        port,
        wireguard: Some(WireguardConfig {
            local_address,
            private_key: url_decode_keep_plus(priv_key),
            peer_public_key: params.get("publickey").cloned().unwrap_or_default(),
            pre_shared_key: params.get("presharedkey").cloned(),
            reserved: params.get("reserved").cloned(),
            mtu: params.get("mtu").and_then(|v| v.parse().ok()),
            keep_alive: params
                .get("persistent-keepalive")
                .or_else(|| params.get("keepalive"))
                .and_then(|v| v.parse().ok()),
            amnezia,
        }),
        ..Default::default()
    })
}

fn parse_masque(
    rest: &str,
    group: &str,
    add_mode: u8,
    g: &SubscribeGlobalConfig,
    sub: Option<&Subscription>,
    cores: &InstalledCores,
    default_insecure: bool,
) -> Option<Node> {
    let (main, hash) = split_fragment(rest);
    let (authority, query) = split_query(main);
    let (auth, host_port) = authority.split_once('@').unwrap_or(("", authority));
    let (address, port) = parse_host_port(host_port, 443)?;
    let params = parse_query(query);
    let pub_key = params
        .get("publickey")
        .or_else(|| params.get("public-key"))
        .or_else(|| params.get("public_key"))
        .cloned();
    let is_warp = pub_key.as_ref().is_some_and(|s| !s.is_empty());

    let core = cores.pick_core(
        sub.and_then(|s| s.other_type.as_deref()),
        g.other_type.as_deref(),
        if is_warp {
            &[CoreType::Tachyon, CoreType::Xray]
        } else {
            &[CoreType::Tachyon, CoreType::SingBox, CoreType::Xray]
        },
    )?;

    let mut ip_v4 = None;
    let mut ip_v6 = None;
    if let Some(addrs) = params.get("address").or_else(|| params.get("ip")) {
        for item in addrs.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            if item.contains(':') {
                ip_v6.get_or_insert_with(|| item.to_string());
            } else {
                ip_v4.get_or_insert_with(|| item.to_string());
            }
        }
    }

    Some(Node {
        remarks: non_empty_or(url_decode(hash), format!("{address}:{port}")),
        group: group.into(),
        add_mode,
        core_type: core,
        protocol: Protocol::Masque,
        address,
        port,
        tls: Some(build_tls_from_params(&params, false, default_insecure)),
        masque: Some(MasqueConfig {
            profile: Some(if is_warp { "cloudflare".into() } else { "standard".into() }),
            vhttp: Some(params.get("alpn").or_else(|| params.get("vhttp")).cloned().unwrap_or_else(|| "auto".into())),
            uri: params.get("uri").cloned(),
            private_key: if is_warp {
                Some(
                    params
                        .get("privatekey")
                        .cloned()
                        .unwrap_or_else(|| url_decode_keep_plus(auth)),
                )
            } else {
                None
            },
            public_key: pub_key,
            ip: ip_v4,
            ipv6: ip_v6,
            mtu: params.get("mtu").and_then(|v| v.parse().ok()),
            path: params.get("path").cloned(),
            headers: BTreeMap::new(),
        }),
        ..Default::default()
    })
}

fn parse_socks_http(
    scheme: &str,
    rest: &str,
    group: &str,
    add_mode: u8,
    g: &SubscribeGlobalConfig,
    sub: Option<&Subscription>,
    cores: &InstalledCores,
    default_insecure: bool,
) -> Option<Node> {
    let (main, hash) = split_fragment(rest);
    let (authority, query) = split_query(main);
    let is_http = scheme == "http" || scheme == "https";
    let default_port = if is_http { if scheme == "https" { 443 } else { 80 } } else { 1080 };
    let (auth, host_port) = authority.split_once('@').unwrap_or(("", authority));
    let (address, port) = parse_host_port(host_port, default_port)?;
    let (username, password) = if auth.is_empty() {
        (None, None)
    } else if let Some((u, p)) = auth.split_once(':') {
        (Some(url_decode(u)), Some(url_decode(p)))
    } else {
        (Some(url_decode(auth)), None)
    };
    let params = parse_query(query);

    let core = cores.pick_core(
        sub.and_then(|s| s.other_type.as_deref()),
        g.other_type.as_deref(),
        &[CoreType::SingBox, CoreType::Xray, CoreType::Tachyon],
    )?;

    Some(Node {
        remarks: non_empty_or(url_decode(hash), format!("{address}:{port}")),
        group: group.into(),
        add_mode,
        core_type: core,
        protocol: if is_http { Protocol::Http } else { Protocol::Socks },
        address,
        port,
        username,
        password,
        uot: params.get("uot").is_some_and(|v| v == "1" || v == "true"),
        tls: if scheme == "https" {
            Some(build_tls_from_params(&params, false, default_insecure))
        } else {
            None
        },
        ..Default::default()
    })
}

fn build_tls_from_params(
    params: &BTreeMap<String, String>,
    is_reality: bool,
    default_insecure: bool,
) -> TlsConfig {
    let insecure = params
        .get("allowinsecure")
        .or_else(|| params.get("insecure"))
        .map(|v| v == "1" || v == "true")
        .unwrap_or(default_insecure);
    let fp = params.get("fp").filter(|s| !s.is_empty()).cloned();
    TlsConfig {
        enabled: true,
        server_name: params
            .get("sni")
            .or_else(|| params.get("peer"))
            .or_else(|| params.get("host"))
            .filter(|s| !s.is_empty())
            .cloned(),
        disable_sni: params.get("disable_sni").is_some_and(|v| v == "1"),
        insecure,
        alpn: params
            .get("alpn")
            .map(|a| a.split(',').map(str::trim).filter(|s| !s.is_empty()).map(str::to_string).collect())
            .unwrap_or_default(),
        pin_sha256: params.get("pcs").or_else(|| params.get("pinsha256")).cloned(),
        utls: fp.is_some() || is_reality,
        fingerprint: fp,
        reality: if is_reality {
            params.get("pbk").map(|pbk| RealityConfig {
                public_key: pbk.clone(),
                short_id: params.get("sid").cloned(),
                spider_x: params.get("spx").cloned(),
                support_x25519mlkem768: false,
            })
        } else {
            None
        },
        ech: params.get("ech").filter(|s| !s.is_empty()).map(|cfg| EchConfig {
            config: Some(cfg.clone()),
            query_server_name: None,
        }),
        ..Default::default()
    }
}

fn build_transport_from_params(tr_type: &str, params: &BTreeMap<String, String>) -> Option<TransportConfig> {
    match tr_type {
        "ws" => Some(TransportConfig::Ws {
            host: params.get("host").cloned(),
            path: params.get("path").cloned(),
            max_early_data: None,
            early_data_header_name: None,
        }),
        "httpupgrade" => Some(TransportConfig::Httpupgrade {
            host: params.get("host").cloned(),
            path: params.get("path").cloned(),
        }),
        "grpc" => Some(TransportConfig::Grpc {
            service_name: params
                .get("servicename")
                .or_else(|| params.get("path"))
                .cloned()
                .unwrap_or_default(),
            idle_timeout: None,
            ping_timeout: None,
            permit_without_stream: false,
        }),
        "xhttp" => Some(TransportConfig::Xhttp {
            host: params.get("host").cloned(),
            path: params.get("path").cloned(),
            mode: params.get("mode").cloned().or_else(|| Some("auto".into())),
            padding_bytes: None,
            no_grpc_header: false,
            extra_json: params.get("extra").cloned(),
            xmux: None,
        }),
        "http" | "h2" => Some(TransportConfig::Http {
            host: params.get("host").map(|h| vec![h.clone()]).unwrap_or_default(),
            path: params.get("path").cloned(),
            idle_timeout: None,
            ping_timeout: None,
        }),
        "quic" => Some(TransportConfig::Quic),
        _ => None,
    }
}

/// Lightweight inline-flow and block-style Clash YAML `proxies:` converter (no heavy YAML crate needed).
fn extract_clash_proxies_to_uris(yaml: &str) -> Vec<String> {
    let mut uris = Vec::new();
    let mut in_proxies = false;
    let mut cur: BTreeMap<String, String> = BTreeMap::new();

    let flush_map = |map: &mut BTreeMap<String, String>, out: &mut Vec<String>| {
        if let Some(u) = clash_map_to_uri(map) {
            out.push(u);
        }
        map.clear();
    };

    for raw in yaml.lines() {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if !raw.starts_with(' ') && !raw.starts_with('\t') {
            if in_proxies {
                flush_map(&mut cur, &mut uris);
            }
            in_proxies = trimmed.starts_with("proxies:");
            continue;
        }
        if !in_proxies {
            continue;
        }
        // Inline flow item: `- { name: ..., type: vless, ... }`
        if let Some(rest) = trimmed.strip_prefix("- {") {
            flush_map(&mut cur, &mut uris);
            let inner = rest.trim_end_matches('}');
            let mut m = BTreeMap::new();
            for part in inner.split(',') {
                if let Some((k, v)) = part.split_once(':') {
                    let key = k.trim().trim_matches('"').trim_matches('\'').to_string();
                    let val = v.trim().trim_matches('"').trim_matches('\'').to_string();
                    m.insert(key, val);
                }
            }
            if let Some(u) = clash_map_to_uri(&m) {
                uris.push(u);
            }
        } else if let Some(rest) = trimmed.strip_prefix("- ") {
            flush_map(&mut cur, &mut uris);
            if let Some((k, v)) = rest.split_once(':') {
                cur.insert(
                    k.trim().to_string(),
                    v.trim().trim_matches('"').trim_matches('\'').to_string(),
                );
            }
        } else if let Some((k, v)) = trimmed.split_once(':') {
            let val = v.trim().trim_matches('"').trim_matches('\'').to_string();
            if !val.is_empty() {
                cur.insert(k.trim().to_string(), val);
            }
        }
    }
    flush_map(&mut cur, &mut uris);
    uris
}

fn clash_map_to_uri(m: &BTreeMap<String, String>) -> Option<String> {
    let ptype = m.get("type")?.as_str();
    let server = m.get("server")?;
    let port = m.get("port")?;
    let name = m.get("name").map(String::as_str).unwrap_or("");
    let sni = m.get("servername").or_else(|| m.get("sni")).map(String::as_str).unwrap_or("");
    let net = m.get("network").map(String::as_str).unwrap_or("tcp");
    match ptype {
        "vless" => {
            let uuid = m.get("uuid")?;
            let sec = if m.contains_key("public-key") { "reality" } else if m.get("tls").is_some_and(|v| v == "true") { "tls" } else { "none" };
            Some(format!("vless://{uuid}@{server}:{port}?type={net}&security={sec}&sni={sni}#{name}"))
        }
        "trojan" => {
            let pw = m.get("password")?;
            Some(format!("trojan://{pw}@{server}:{port}?type={net}&security=tls&sni={sni}#{name}"))
        }
        "ss" => {
            let cipher = m.get("cipher")?;
            let pw = m.get("password")?;
            let b64 = base64::engine::general_purpose::STANDARD.encode(format!("{cipher}:{pw}"));
            Some(format!("ss://{b64}@{server}:{port}#{name}"))
        }
        "hysteria2" => {
            let pw = m.get("password")?;
            Some(format!("hy2://{pw}@{server}:{port}?sni={sni}#{name}"))
        }
        "anytls" => {
            let pw = m.get("password")?;
            Some(format!("anytls://{pw}@{server}:{port}?sni={sni}#{name}"))
        }
        _ => None,
    }
}

fn is_filtered_out(remarks: &str, g: &SubscribeGlobalConfig, sub: Option<&Subscription>) -> bool {
    let (mode, discard, keep) = match sub.and_then(|s| s.filter_keyword_mode) {
        Some(m @ 0..=4) => {
            let s = sub.unwrap();
            (m, &s.filter_discard_list, &s.filter_keep_list)
        }
        _ => (g.filter_keyword_mode, &g.filter_discard_list, &g.filter_keep_list),
    };
    let matches_any = |list: &[String]| {
        list.iter()
            .flat_map(|row| row.split('|'))
            .filter(|k| !k.is_empty())
            .any(|k| remarks.contains(k))
    };
    match mode {
        1 => matches_any(discard),
        2 => !matches_any(keep),
        3 => matches_any(discard) && !matches_any(keep),
        4 => matches_any(discard) || !matches_any(keep),
        _ => false,
    }
}

fn split_fragment(s: &str) -> (&str, &str) {
    s.split_once('#').unwrap_or((s, ""))
}

fn split_query(s: &str) -> (&str, &str) {
    s.split_once('?').unwrap_or((s, ""))
}

fn parse_query(q: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for pair in q.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            let key = url_decode(k).to_ascii_lowercase();
            let val = url_decode_keep_plus(v);
            if !key.is_empty() {
                map.insert(key, val);
            }
        }
    }
    map
}

fn parse_host_port(hp: &str, default_port: u16) -> Option<(String, u16)> {
    let clean = hp.split('/').next().unwrap_or(hp);
    if let Some(inner) = clean.strip_prefix('[') {
        let (host, rest) = inner.split_once(']')?;
        let port = rest
            .strip_prefix(':')
            .and_then(|p| p.parse::<u16>().ok())
            .unwrap_or(default_port);
        Some((host.to_string(), port))
    } else if let Some((h, p)) = clean.rsplit_once(':') {
        if let Ok(port) = p.parse::<u16>() {
            Some((h.to_string(), port))
        } else {
            Some((clean.to_string(), default_port))
        }
    } else if !clean.is_empty() {
        Some((clean.to_string(), default_port))
    } else {
        None
    }
}

fn url_decode(s: &str) -> String {
    url_decode_impl(s, true)
}

fn url_decode_keep_plus(s: &str) -> String {
    url_decode_impl(s, false)
}

fn url_decode_impl(s: &str, plus_as_space: bool) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex) = u8::from_str_radix(&s[i + 1..i + 3], 16) {
                out.push(hex);
                i += 3;
                continue;
            }
        } else if plus_as_space && bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn decode_b64_loose(input: &str) -> Option<String> {
    let clean: String = input
        .chars()
        .filter(|c| !c.is_whitespace())
        .map(|c| match c {
            '-' => '+',
            '_' => '/',
            other => other,
        })
        .collect();
    let padded = match clean.len() % 4 {
        2 => format!("{clean}=="),
        3 => format!("{clean}="),
        _ => clean,
    };
    let bytes = base64::engine::general_purpose::STANDARD.decode(&padded).ok()?;
    String::from_utf8(bytes).ok()
}

fn non_empty_or(val: String, fallback: String) -> String {
    if val.trim().is_empty() { fallback } else { val }
}

/// Stable content-based identity fingerprint for a proxy node (independent of list order or remark).
pub fn node_identity_key(node: &Node) -> String {
    let mut parts: Vec<String> = Vec::with_capacity(16);
    parts.push(format!("{:?}", node.protocol));
    parts.push(node.address.trim().to_ascii_lowercase());
    parts.push(node.port.to_string());
    if let Some(ref v) = node.uuid {
        parts.push(format!("u:{}", v.trim()));
    }
    if let Some(ref v) = node.username {
        parts.push(format!("usr:{}", v.trim()));
    }
    if let Some(ref v) = node.password {
        parts.push(format!("pw:{}", v.trim()));
    }
    if let Some(ref v) = node.method {
        parts.push(format!("m:{}", v.trim().to_ascii_lowercase()));
    }
    if let Some(ref v) = node.flow {
        parts.push(format!("f:{}", v.trim()));
    }
    if let Some(ref tls) = node.tls {
        parts.push(format!(
            "tls:{}:{}:{}",
            if tls.enabled { 1 } else { 0 },
            if tls.insecure { 1 } else { 0 },
            if tls.disable_sni { 1 } else { 0 }
        ));
        if let Some(ref sni) = tls.server_name {
            parts.push(format!("sni:{}", sni.trim().to_ascii_lowercase()));
        }
        if !tls.alpn.is_empty() {
            parts.push(format!("alpn:{}", tls.alpn.join(",")));
        }
        if let Some(ref fp) = tls.fingerprint {
            if !fp.trim().is_empty() {
                parts.push(format!("fp:{}", fp.trim().to_ascii_lowercase()));
            }
        }
        if let Some(ref r) = tls.reality {
            parts.push(format!("pbk:{}", r.public_key.trim()));
            if let Some(ref sid) = r.short_id {
                parts.push(format!("sid:{}", sid.trim()));
            }
        }
        if tls.ech.is_some() {
            parts.push("ech:1".into());
        }
    } else {
        parts.push("tls:0:0:0".into());
    }
    if let Some(ref tr) = node.transport {
        match tr {
            TransportConfig::Tcp { http_guise, host, path } => {
                parts.push(format!("tr:tcp:{}:{}:{}", http_guise, host.join(","), path.join(",")));
            }
            TransportConfig::Http { host, path, .. } => {
                parts.push(format!("tr:http:{}:{}", host.join(","), path.as_deref().unwrap_or("")));
            }
            TransportConfig::Ws { host, path, .. } => {
                parts.push(format!("tr:ws:{}:{}", host.as_deref().unwrap_or(""), path.as_deref().unwrap_or("")));
            }
            TransportConfig::Httpupgrade { host, path } => {
                parts.push(format!("tr:hu:{}:{}", host.as_deref().unwrap_or(""), path.as_deref().unwrap_or("")));
            }
            TransportConfig::Grpc { service_name, .. } => {
                parts.push(format!("tr:grpc:{service_name}"));
            }
            TransportConfig::Quic => {
                parts.push("tr:quic".into());
            }
            TransportConfig::Xhttp { host, path, mode, .. } => {
                parts.push(format!(
                    "tr:xhttp:{}:{}:{}",
                    host.as_deref().unwrap_or(""),
                    path.as_deref().unwrap_or(""),
                    mode.as_deref().unwrap_or("")
                ));
            }
        }
    }
    if let Some(ref hy2) = node.hysteria2 {
        if let Some(ref obfs) = hy2.obfs_type {
            parts.push(format!("hy2o:{obfs}:{}", hy2.obfs_password.as_deref().unwrap_or("")));
        }
    }
    if let Some(ref wg) = node.wireguard {
        parts.push(format!("wg:{}:{}", wg.private_key, wg.peer_public_key));
    }
    if let Some(ref mq) = node.masque {
        if let Some(ref pk) = mq.private_key {
            parts.push(format!("mq:{pk}"));
        }
        if let Some(ref uri) = mq.uri {
            parts.push(format!("mqu:{uri}"));
        }
    }
    parts.join("|")
}

fn make_stable_node_id(scope: &str, identity: &str, dup_index: usize) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(scope.as_bytes());
    h.update(b"|");
    h.update(identity.as_bytes());
    if dup_index > 0 {
        h.update(format!("|#{dup_index}").as_bytes());
    }
    let digest = h.finalize();
    let mut id = String::from("n_");
    for b in &digest[..6] {
        id.push_str(&format!("{b:02x}"));
    }
    id
}

fn assign_stable_node_ids(nodes: &mut [Node], scope: &str, sub_id: Option<&str>) {
    let mut seen: BTreeMap<String, usize> = BTreeMap::new();
    for n in nodes.iter_mut() {
        if let Some(sid) = sub_id {
            n.sub_id = Some(sid.to_string());
        }
        if n.id.is_empty() {
            let ident = node_identity_key(n);
            let dup = seen.entry(ident.clone()).or_insert(0);
            let idx = *dup;
            *dup += 1;
            n.id = make_stable_node_id(scope, &ident, idx);
        }
    }
}

/// Merge newly fetched nodes for a subscription into the full node list while:
/// - matching ownership by stable `sub_id` (falling back to legacy `sub_id == None && group == remark`)
/// - reusing previous node IDs when identity matches so config/shunt/ACL/Socks references stay intact
/// - preserving all manual nodes and nodes belonging to other subscriptions.
pub fn merge_subscription_nodes(
    existing: Vec<Node>,
    sub: &Subscription,
    parsed: Vec<Node>,
) -> Vec<Node> {
    merge_subscription_nodes_with_diff(existing, sub, parsed).0
}

/// Same as `merge_subscription_nodes`, additionally returning `changed: bool` via direct
/// structural comparison (zero JSON serialization overhead).
pub fn merge_subscription_nodes_with_diff(
    existing: Vec<Node>,
    sub: &Subscription,
    parsed: Vec<Node>,
) -> (Vec<Node>, bool) {
    use std::collections::{HashSet, VecDeque};

    let mut kept = Vec::with_capacity(existing.len());
    let mut old_sub_nodes: Vec<Node> = Vec::new();
    let mut old_by_identity: BTreeMap<String, VecDeque<Node>> = BTreeMap::new();
    let mut occupied_ids: HashSet<String> = HashSet::new();

    for n in existing {
        let belongs_to_sub = n.add_mode == 2
            && (n.sub_id.as_deref() == Some(sub.id.as_str())
                || (n.sub_id.is_none()
                    && !sub.remark.is_empty()
                    && n.group.eq_ignore_ascii_case(&sub.remark)));
        if belongs_to_sub {
            old_by_identity
                .entry(node_identity_key(&n))
                .or_default()
                .push_back(n.clone());
            old_sub_nodes.push(n);
        } else {
            occupied_ids.insert(n.id.clone());
            kept.push(n);
        }
    }

    let scope = if sub.id.is_empty() {
        sub.remark.as_str()
    } else {
        sub.id.as_str()
    };

    let mut seen_ident: BTreeMap<String, usize> = BTreeMap::new();
    let mut new_sub_nodes: Vec<Node> = Vec::with_capacity(parsed.len());
    for mut node in parsed {
        node.add_mode = 2;
        node.group = sub.remark.clone();
        node.sub_id = if sub.id.is_empty() {
            None
        } else {
            Some(sub.id.clone())
        };

        let ident = node_identity_key(&node);
        let reused_old = old_by_identity
            .get_mut(&ident)
            .and_then(|q| q.pop_front())
            .filter(|old| !occupied_ids.contains(&old.id));

        let final_id = if let Some(old_node) = reused_old {
            // Preserve local user overrides (chain proxy, DNS resolver, strategy, mux, and TLS pinning/cert)
            if node.chain_proxy.is_none() && old_node.chain_proxy.is_some() {
                node.chain_proxy = old_node.chain_proxy;
            }
            if node.domain_resolver.is_none() && old_node.domain_resolver.is_some() {
                node.domain_resolver = old_node.domain_resolver;
            }
            if node.domain_strategy.is_none() && old_node.domain_strategy.is_some() {
                node.domain_strategy = old_node.domain_strategy;
            }
            if node.iface.is_none() && old_node.iface.is_some() {
                node.iface = old_node.iface;
            }
            if node.mux.is_none() && old_node.mux.is_some() {
                node.mux = old_node.mux;
            }
            if !node.uot && old_node.uot {
                node.uot = true;
            }
            if let (Some(new_tls), Some(old_tls)) = (node.tls.as_mut(), old_node.tls.as_ref()) {
                if new_tls.pin_sha256.is_none() && old_tls.pin_sha256.is_some() {
                    new_tls.pin_sha256 = old_tls.pin_sha256.clone();
                }
                if new_tls.certificate_pem.is_none() && old_tls.certificate_pem.is_some() {
                    new_tls.certificate_pem = old_tls.certificate_pem.clone();
                }
            }
            old_node.id
        } else {
            let entry = seen_ident.entry(ident.clone()).or_insert(0);
            let mut candidate;
            loop {
                let idx = *entry;
                *entry += 1;
                candidate = make_stable_node_id(scope, &ident, idx);
                if !occupied_ids.contains(&candidate) {
                    break;
                }
            }
            candidate
        };
        occupied_ids.insert(final_id.clone());
        node.id = final_id;
        new_sub_nodes.push(node);
    }

    let changed = old_sub_nodes != new_sub_nodes;
    kept.extend(new_sub_nodes);
    (kept, changed)
}

