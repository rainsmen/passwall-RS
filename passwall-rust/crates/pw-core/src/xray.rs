use crate::{
    CoreAdapter, CoreError, CoreRunRequest, GeneratedCoreConfig, ProtoProxyRequest,
    parse_wireguard_reserved,
};
use pw_model::{
    AppConfig, ChainProxy, CoreType, Node, Protocol, RemoteDnsProtocol, StoreSnapshot, TcpProxyWay,
    TransportConfig, validate_nodes_graph,
};
use serde_json::{Map, Value, json};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

pub struct XrayAdapter;

impl CoreAdapter for XrayAdapter {
    fn core_type(&self) -> CoreType {
        CoreType::Xray
    }
    fn binary_path(&self, apps: &AppConfig) -> PathBuf {
        PathBuf::from(&apps.xray_file)
    }
    fn supports_redirect(&self) -> bool {
        true
    }
    fn check_args(&self, config_path: &Path) -> Vec<String> {
        vec![
            "run".into(),
            "-test".into(),
            "-c".into(),
            config_path.display().to_string(),
        ]
    }
    fn run_args(&self, config_path: &Path) -> Vec<String> {
        vec!["run".into(), "-c".into(), config_path.display().to_string()]
    }
    fn generate_config(
        &self,
        req: &CoreRunRequest,
        snap: &StoreSnapshot,
    ) -> Result<GeneratedCoreConfig, CoreError> {
        let mut inbounds = Vec::new();
        let mut outbounds = Vec::new();
        let mut rules = Vec::new();
        let mut direct_node_ids = BTreeSet::new();

        if let Some(socks_port) = req.local_socks_port {
            let mut settings = Map::new();
            settings.insert("udp".into(), json!(true));
            if let (Some(u), Some(p)) = (&req.local_socks_username, &req.local_socks_password) {
                if !u.is_empty() && !p.is_empty() {
                    settings.insert("auth".into(), json!("password"));
                    settings.insert("accounts".into(), json!([{ "user": u, "pass": p }]));
                }
            } else {
                settings.insert("auth".into(), json!("noauth"));
            }
            inbounds.push(json!({
                "tag": "socks-in",
                "listen": req.local_socks_address.as_deref().unwrap_or("0.0.0.0"),
                "port": socks_port,
                "protocol": "socks",
                "settings": Value::Object(settings),
                "sniffing": { "enabled": true, "destOverride": ["http", "tls", "quic"] }
            }));
        }

        if let Some(http_port) = req.local_http_port {
            inbounds.push(json!({
                "tag": "http-in",
                "listen": req.local_http_address.as_deref().unwrap_or("0.0.0.0"),
                "port": http_port,
                "protocol": "http"
            }));
        }

        if let Some(redir_port) = req.redir_port {
            let tproxy = match req.tcp_proxy_way {
                TcpProxyWay::Tproxy => "tproxy",
                TcpProxyWay::Redirect => "redirect",
            };
            inbounds.push(json!({
                "tag": "tproxy",
                "listen": "::",
                "port": redir_port,
                "protocol": "dokodemo-door",
                "settings": { "network": "tcp,udp", "followRedirect": true },
                "streamSettings": { "sockopt": { "tproxy": tproxy } },
                "sniffing": { "enabled": true, "destOverride": ["http", "tls", "quic"] }
            }));
        }

        if let Some(ref node_id) = req.node_id {
            validate_nodes_graph(&snap.nodes).map_err(CoreError::InvalidConfig)?;
            let node = snap
                .find_node(node_id)
                .ok_or_else(|| CoreError::NodeNotFound(node_id.clone()))?;
            let mut emitted_tags: BTreeSet<String> = BTreeSet::new();
            let default_outbound_tag: String = if node.protocol == Protocol::Shunt {
                let shunt = node.shunt.as_ref().cloned().unwrap_or_default();
                let def_tag = match shunt.default_node.as_str() {
                    "_direct" | "" => "direct".to_string(),
                    "_blackhole" => "blackhole".to_string(),
                    def_id => {
                        let def_node = snap
                            .find_node(def_id)
                            .ok_or_else(|| CoreError::NodeNotFound(def_id.to_string()))?;
                        emit_xray_node_chain(
                            def_node,
                            "default",
                            snap,
                            &mut outbounds,
                            &mut emitted_tags,
                            &mut direct_node_ids,
                        )?
                    }
                };
                for rule in &snap.shunt_rules {
                    if shunt.shunt_group != rule.group {
                        continue;
                    }
                    let Some(rt) = shunt.rules.get(&rule.id) else {
                        continue;
                    };
                    if rule.invert {
                        return Err(CoreError::InvalidConfig(format!(
                            "Xray adapter does not support `invert = true` on shunt rule '{}'; switch core to Tachyon/Sing-Box or disable invert",
                            rule.id
                        )));
                    }
                    if let Some(ref ptag) = rt.proxy_tag {
                        if !ptag.trim().is_empty() {
                            return Err(CoreError::InvalidConfig(format!(
                                "Xray adapter does not support per-rule `proxy_tag` ('{ptag}') on shunt rule '{}'",
                                rule.id
                            )));
                        }
                    }
                    let ob_tag = match rt.target.as_str() {
                        "_direct" => "direct".to_string(),
                        "_blackhole" => "blackhole".to_string(),
                        "_default" => def_tag.clone(),
                        nid => {
                            let target_node = snap
                                .find_node(nid)
                                .ok_or_else(|| CoreError::NodeNotFound(nid.to_string()))?;
                            let t = format!("shunt-{}", rule.id);
                            emit_xray_node_chain(
                                target_node,
                                &t,
                                snap,
                                &mut outbounds,
                                &mut emitted_tags,
                                &mut direct_node_ids,
                            )?
                        }
                    };
                    let mut xr = Map::new();
                    xr.insert("type".into(), json!("field"));
                    xr.insert("outboundTag".into(), json!(ob_tag));
                    if !rule.domain_list.is_empty() {
                        xr.insert("domain".into(), json!(rule.domain_list));
                    }
                    if !rule.ip_list.is_empty() {
                        xr.insert("ip".into(), json!(rule.ip_list));
                    }
                    if let Some(ref net) = rule.network {
                        xr.insert("network".into(), json!(net));
                    }
                    if let Some(ref p) = rule.port {
                        xr.insert("port".into(), json!(p));
                    }
                    if !rule.source.is_empty() {
                        xr.insert("source".into(), json!(rule.source));
                    }
                    if !rule.protocol.is_empty() {
                        xr.insert("protocol".into(), json!(rule.protocol));
                    }
                    if !rule.inbound.is_empty() {
                        let mapped_inbounds: Vec<String> = rule
                            .inbound
                            .iter()
                            .map(|ib| match ib.as_str() {
                                "socks" => "socks-in".to_string(),
                                "http" => "http-in".to_string(),
                                other => other.to_string(),
                            })
                            .collect();
                        xr.insert("inboundTag".into(), json!(mapped_inbounds));
                    }
                    rules.push(Value::Object(xr));
                }
                def_tag
            } else {
                emit_xray_node_chain(
                    node,
                    "proxy",
                    snap,
                    &mut outbounds,
                    &mut emitted_tags,
                    &mut direct_node_ids,
                )?
            };

            // Ensure explicit catch-all fallback rule matches configured default_outbound_tag
            rules.push(json!({
                "type": "field",
                "network": "tcp,udp",
                "outboundTag": default_outbound_tag
            }));
        } else if let Some((ref socks_addr, socks_port)) = req.dns_socks {
            // Standalone DNS core mode: route remote DNS egress through the local proxy SOCKS5 port
            outbounds.push(json!({
                "tag": "dns_socks_out",
                "protocol": "socks",
                "settings": {
                    "servers": [{ "address": socks_addr, "port": socks_port }]
                },
                "streamSettings": { "sockopt": { "mark": 255 } }
            }));
            rules.push(json!({
                "type": "field",
                "network": "tcp,udp",
                "outboundTag": "dns_socks_out"
            }));
        }

        outbounds.push(json!({
            "tag": "direct",
            "protocol": "freedom",
            "streamSettings": { "sockopt": { "mark": 255 } }
        }));
        outbounds.push(json!({
            "tag": "blackhole",
            "protocol": "blackhole"
        }));

        let mut dns_obj = Map::new();
        if let Some(dns_port) = req.dns_listen_port {
            inbounds.push(json!({
                "tag": "dns-in",
                "listen": "127.0.0.1",
                "port": dns_port,
                "protocol": "dokodemo-door",
                "settings": { "address": "1.1.1.1", "port": 53, "network": "tcp,udp" }
            }));
            rules.insert(
                0,
                json!({ "type": "field", "inboundTag": ["dns-in"], "outboundTag": "dns-out" }),
            );
            outbounds.push(json!({ "tag": "dns-out", "protocol": "dns" }));

            let mut servers = Vec::new();
            match req.remote_dns_protocol.unwrap_or(RemoteDnsProtocol::Tcp) {
                RemoteDnsProtocol::Doh | RemoteDnsProtocol::Http3 => {
                    servers.push(json!(req.remote_dns_doh.as_deref().unwrap_or("https://1.1.1.1/dns-query")));
                }
                RemoteDnsProtocol::Udp => {
                    let (addr, port) = req.remote_dns_server.clone().unwrap_or(("1.1.1.1".into(), 53));
                    servers.push(json!({ "address": addr, "port": port }));
                }
                RemoteDnsProtocol::Tcp => {
                    let (addr, port) = req.remote_dns_server.clone().unwrap_or(("1.1.1.1".into(), 53));
                    let host_uri = if addr.parse::<std::net::Ipv6Addr>().is_ok() {
                        format!("[{addr}]")
                    } else {
                        addr
                    };
                    servers.push(json!({ "address": format!("tcp://{host_uri}"), "port": port }));
                }
                RemoteDnsProtocol::Tls | RemoteDnsProtocol::Quic => {
                    return Err(CoreError::InvalidConfig(
                        "Xray DNS adapter supports TCP/UDP/DoH remote DNS; switch remote_protocol to tcp/udp/doh or switch DNS core to Tachyon/Sing-Box".into()
                    ));
                }
            }
            if req.remote_dns_fake {
                servers.insert(0, json!("fakedns"));
            }
            dns_obj.insert("servers".into(), Value::Array(servers));
            let query_strategy = match req.remote_dns_strategy.as_str() {
                "UseIPv4" | "ipv4_only" => "UseIPv4",
                "UseIPv6" | "ipv6_only" => "UseIPv6",
                _ => "UseIP",
            };
            dns_obj.insert("queryStrategy".into(), json!(query_strategy));
            if let Some(ref cip) = req.remote_dns_client_ip {
                dns_obj.insert("clientIp".into(), json!(cip));
            }
        }

        let mut root = Map::new();
        root.insert(
            "log".into(),
            json!({
                "loglevel": if req.log_enabled { req.log_level.as_str() } else { "none" }
            }),
        );
        if !dns_obj.is_empty() {
            root.insert("dns".into(), Value::Object(dns_obj));
        }
        root.insert("inbounds".into(), Value::Array(inbounds));
        root.insert("outbounds".into(), Value::Array(outbounds));
        root.insert(
            "routing".into(),
            json!({
                "domainStrategy": "IPIfNonMatch",
                "rules": rules
            }),
        );

        Ok(GeneratedCoreConfig {
            config_text: serde_json::to_string_pretty(&Value::Object(root))?,
            direct_node_ids: direct_node_ids.into_iter().collect(),
            required_geosite_tags: Vec::new(),
            required_geoip_tags: Vec::new(),
        })
    }

    fn generate_proto_config(&self, req: &ProtoProxyRequest) -> Result<String, CoreError> {
        let mut inbounds = Vec::new();
        if let Some(p) = req.local_socks_port {
            inbounds.push(json!({
                "tag": "socks-in",
                "listen": req.local_socks_address.as_deref().unwrap_or("0.0.0.0"),
                "port": p,
                "protocol": "socks",
                "settings": { "udp": true, "auth": "noauth" }
            }));
        }
        if let Some(p) = req.local_http_port {
            inbounds.push(json!({
                "tag": "http-in",
                "listen": req.local_http_address.as_deref().unwrap_or("0.0.0.0"),
                "port": p,
                "protocol": "http"
            }));
        }
        let cfg = json!({
            "log": { "loglevel": "warning" },
            "inbounds": inbounds,
            "outbounds": [{
                "tag": "out",
                "protocol": req.server_proto,
                "settings": {
                    "servers": [{
                        "address": req.server_address,
                        "port": req.server_port
                    }]
                }
            }]
        });
        Ok(serde_json::to_string_pretty(&cfg)?)
    }
}

fn emit_xray_node_chain(
    node: &Node,
    tag: &str,
    snap: &StoreSnapshot,
    outbounds: &mut Vec<Value>,
    emitted_tags: &mut BTreeSet<String>,
    direct_node_ids: &mut BTreeSet<String>,
) -> Result<String, CoreError> {
    emit_xray_node_chain_depth(node, tag, snap, outbounds, emitted_tags, direct_node_ids, 0)
}

fn emit_xray_node_chain_depth(
    node: &Node,
    tag: &str,
    snap: &StoreSnapshot,
    outbounds: &mut Vec<Value>,
    emitted_tags: &mut BTreeSet<String>,
    direct_node_ids: &mut BTreeSet<String>,
    depth: usize,
) -> Result<String, CoreError> {
    if depth >= 64 {
        return Err(CoreError::InvalidConfig(format!(
            "Xray proxy chain depth exceeded limit (64) at node '{}'",
            node.id
        )));
    }
    if matches!(
        node.protocol,
        Protocol::UrlTest | Protocol::Balancing | Protocol::Shunt
    ) {
        return Err(CoreError::InvalidConfig(format!(
            "Xray adapter does not support nested special protocol `{:?}` on node '{}'",
            node.protocol, node.id
        )));
    }
    if node.protocol == Protocol::Iface {
        let iface = node.iface.as_deref().unwrap_or("");
        if emitted_tags.insert(tag.to_string()) {
            let mut sockopt = Map::new();
            sockopt.insert("mark".into(), json!(255));
            if !iface.is_empty() {
                sockopt.insert("interface".into(), json!(iface));
            }
            outbounds.push(json!({
                "tag": tag,
                "protocol": "freedom",
                "streamSettings": { "sockopt": Value::Object(sockopt) }
            }));
        }
        return Ok(tag.to_string());
    }

    let mut dialer_proxy: Option<String> = None;
    let mut bind_iface: Option<String> = None;
    match &node.chain_proxy {
        Some(ChainProxy::Preproxy { node_id }) => {
            let pre = snap
                .find_node(node_id)
                .ok_or_else(|| CoreError::NodeNotFound(node_id.clone()))?;
            let pre_tag = format!("pre-{}", pre.id);
            let actual_pre = emit_xray_node_chain_depth(
                pre,
                &pre_tag,
                snap,
                outbounds,
                emitted_tags,
                direct_node_ids,
                depth + 1,
            )?;
            dialer_proxy = Some(actual_pre);
        }
        Some(ChainProxy::OutboundIface { iface }) => {
            bind_iface = Some(iface.clone());
        }
        _ => {}
    }

    if dialer_proxy.is_none() && !node.address.is_empty() {
        direct_node_ids.insert(node.id.clone());
    }
    if emitted_tags.insert(tag.to_string()) {
        outbounds.push(build_xray_outbound(
            node,
            tag,
            dialer_proxy.as_deref(),
            bind_iface.as_deref(),
        )?);
    }

    if let Some(ChainProxy::Landing { node_id }) = &node.chain_proxy {
        let landing = snap
            .find_node(node_id)
            .ok_or_else(|| CoreError::NodeNotFound(node_id.clone()))?;
        let landing_tag = format!("{tag}-land-{}", landing.id);
        if emitted_tags.insert(landing_tag.clone()) {
            outbounds.push(build_xray_outbound(
                landing,
                &landing_tag,
                Some(tag),
                None,
            )?);
        }
        return Ok(landing_tag);
    }

    Ok(tag.to_string())
}

fn build_xray_outbound(
    node: &Node,
    tag: &str,
    dialer_proxy: Option<&str>,
    bind_iface: Option<&str>,
) -> Result<Value, CoreError> {
    let mut stream = Map::new();
    let mut sockopt = Map::new();
    sockopt.insert("mark".into(), json!(255));
    if let Some(dp) = dialer_proxy {
        sockopt.insert("dialerProxy".into(), json!(dp));
    }
    if let Some(iface) = bind_iface {
        sockopt.insert("interface".into(), json!(iface));
    }
    stream.insert("sockopt".into(), Value::Object(sockopt));

    if let Some(ref tr) = node.transport {
        match tr {
            TransportConfig::Ws { host, path, .. } => {
                stream.insert("network".into(), json!("ws"));
                stream.insert(
                    "wsSettings".into(),
                    json!({
                        "path": path.as_deref().unwrap_or("/"),
                        "host": host.as_deref().unwrap_or("")
                    }),
                );
            }
            TransportConfig::Grpc { service_name, .. } => {
                stream.insert("network".into(), json!("grpc"));
                stream.insert("grpcSettings".into(), json!({ "serviceName": service_name }));
            }
            TransportConfig::Httpupgrade { host, path } => {
                stream.insert("network".into(), json!("httpupgrade"));
                stream.insert(
                    "httpupgradeSettings".into(),
                    json!({
                        "host": host.as_deref().unwrap_or(""),
                        "path": path.as_deref().unwrap_or("/")
                    }),
                );
            }
            TransportConfig::Xhttp { host, path, mode, .. } => {
                stream.insert("network".into(), json!("xhttp"));
                stream.insert(
                    "xhttpSettings".into(),
                    json!({
                        "host": host.as_deref().unwrap_or(""),
                        "path": path.as_deref().unwrap_or("/"),
                        "mode": mode.as_deref().unwrap_or("auto")
                    }),
                );
            }
            TransportConfig::Tcp { http_guise, .. } => {
                if *http_guise {
                    return Err(CoreError::InvalidConfig(format!(
                        "Xray adapter does not support TCP HTTP guise on node '{}'",
                        node.id
                    )));
                }
                stream.insert("network".into(), json!("raw"));
            }
            TransportConfig::Http { .. } => {
                return Err(CoreError::InvalidConfig(format!(
                    "Xray adapter does not support HTTP/2 transport on node '{}'; use ws/grpc/httpupgrade/xhttp or switch core",
                    node.id
                )));
            }
            TransportConfig::Quic => {
                return Err(CoreError::InvalidConfig(format!(
                    "Xray adapter does not support QUIC transport on node '{}'",
                    node.id
                )));
            }
        }
    } else {
        stream.insert("network".into(), json!("raw"));
    }

    if let Some(ref tls) = node.tls {
        if tls.enabled {
            if let Some(ref r) = tls.reality {
                stream.insert("security".into(), json!("reality"));
                stream.insert(
                    "realitySettings".into(),
                    json!({
                        "serverName": tls.server_name.as_deref().unwrap_or(&node.address),
                        "fingerprint": tls.fingerprint.as_deref().unwrap_or("chrome"),
                        "publicKey": r.public_key,
                        "shortId": r.short_id.as_deref().unwrap_or(""),
                        "spiderX": r.spider_x.as_deref().unwrap_or("")
                    }),
                );
            } else {
                stream.insert("security".into(), json!("tls"));
                stream.insert(
                    "tlsSettings".into(),
                    json!({
                        "serverName": tls.server_name.as_deref().unwrap_or(&node.address),
                        "allowInsecure": tls.insecure,
                        "fingerprint": tls.fingerprint.as_deref().unwrap_or("")
                    }),
                );
            }
        }
    }

    let (protocol, settings) = match node.protocol {
        Protocol::Vless => (
            "vless",
            json!({
                "vnext": [{
                    "address": node.address,
                    "port": node.port,
                    "users": [{
                        "id": node.uuid.as_deref().unwrap_or(""),
                        "encryption": node.encryption.as_deref().unwrap_or("none"),
                        "flow": node.flow.as_deref().unwrap_or("")
                    }]
                }]
            }),
        ),
        Protocol::Vmess => (
            "vmess",
            json!({
                "vnext": [{
                    "address": node.address,
                    "port": node.port,
                    "users": [{
                        "id": node.uuid.as_deref().unwrap_or(""),
                        "security": node.security.as_deref().unwrap_or("auto")
                    }]
                }]
            }),
        ),
        Protocol::Trojan => (
            "trojan",
            json!({
                "servers": [{
                    "address": node.address,
                    "port": node.port,
                    "password": node.password.as_deref().unwrap_or("")
                }]
            }),
        ),
        Protocol::Shadowsocks => (
            "shadowsocks",
            json!({
                "servers": [{
                    "address": node.address,
                    "port": node.port,
                    "method": node.method.as_deref().unwrap_or("aes-128-gcm"),
                    "password": node.password.as_deref().unwrap_or("")
                }]
            }),
        ),
        Protocol::Wireguard => {
            let wg = node.wireguard.as_ref().cloned().unwrap_or_default();
            let mut s = json!({
                "secretKey": wg.private_key,
                "address": wg.local_address,
                "mtu": wg.mtu.unwrap_or(1420),
                "peers": [{
                    "publicKey": wg.peer_public_key,
                    "endpoint": if node.address.parse::<std::net::Ipv6Addr>().is_ok() {
                        format!("[{}]:{}", node.address, node.port)
                    } else {
                        format!("{}:{}", node.address, node.port)
                    }
                }]
            });
            if let Some(res) = wg.reserved.as_deref().and_then(parse_wireguard_reserved) {
                s["reserved"] = json!(res);
            }
            ("wireguard", s)
        }
        Protocol::Socks => {
            let mut srv = json!({ "address": node.address, "port": node.port });
            if node.username.as_deref().is_some_and(|u| !u.is_empty())
                || node.password.as_deref().is_some_and(|p| !p.is_empty())
            {
                srv["users"] = json!([{
                    "user": node.username.as_deref().unwrap_or(""),
                    "pass": node.password.as_deref().unwrap_or("")
                }]);
            }
            ("socks", json!({ "servers": [srv] }))
        }
        Protocol::Http => {
            let mut srv = json!({ "address": node.address, "port": node.port });
            if node.username.as_deref().is_some_and(|u| !u.is_empty())
                || node.password.as_deref().is_some_and(|p| !p.is_empty())
            {
                srv["users"] = json!([{
                    "user": node.username.as_deref().unwrap_or(""),
                    "pass": node.password.as_deref().unwrap_or("")
                }]);
            }
            ("http", json!({ "servers": [srv] }))
        }
        _ => {
            return Err(CoreError::UnsupportedProtocol {
                core: CoreType::Xray,
                protocol: format!("{:?}", node.protocol),
            });
        }
    };

    Ok(json!({
        "tag": tag,
        "protocol": protocol,
        "settings": settings,
        "streamSettings": Value::Object(stream)
    }))
}
