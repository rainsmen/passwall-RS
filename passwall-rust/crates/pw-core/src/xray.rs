use crate::{
    CoreAdapter, CoreError, CoreRunRequest, GeneratedCoreConfig, ProtoProxyRequest,
    parse_wireguard_reserved,
};
use pw_model::{
    AppConfig, CoreType, Node, Protocol, RemoteDnsProtocol, StoreSnapshot, TcpProxyWay,
    TransportConfig,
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
            let node = snap
                .find_node(node_id)
                .ok_or_else(|| CoreError::NodeNotFound(node_id.clone()))?;
            if node.protocol == Protocol::Shunt {
                let shunt = node.shunt.as_ref().cloned().unwrap_or_default();
                if shunt.default_node != "_direct" && shunt.default_node != "_blackhole" {
                    if let Some(def_node) = snap.find_node(&shunt.default_node) {
                        outbounds.push(build_xray_outbound(def_node, "default")?);
                        direct_node_ids.insert(def_node.id.clone());
                    }
                }
                for rule in &snap.shunt_rules {
                    if shunt.shunt_group != rule.group {
                        continue;
                    }
                    let Some(rt) = shunt.rules.get(&rule.id) else {
                        continue;
                    };
                    let ob_tag = match rt.target.as_str() {
                        "_direct" => "direct".to_string(),
                        "_blackhole" => "blackhole".to_string(),
                        "_default" => {
                            if shunt.default_node == "_direct" {
                                "direct".to_string()
                            } else if shunt.default_node == "_blackhole" {
                                "blackhole".to_string()
                            } else {
                                "default".to_string()
                            }
                        }
                        nid => {
                            if let Some(target_node) = snap.find_node(nid) {
                                let t = format!("shunt-{}", rule.id);
                                outbounds.push(build_xray_outbound(target_node, &t)?);
                                direct_node_ids.insert(target_node.id.clone());
                                t
                            } else {
                                continue;
                            }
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
                    rules.push(Value::Object(xr));
                }
            } else {
                outbounds.push(build_xray_outbound(node, "proxy")?);
                direct_node_ids.insert(node.id.clone());
            }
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
                RemoteDnsProtocol::Doh => {
                    servers.push(json!(req.remote_dns_doh.as_deref().unwrap_or("https://1.1.1.1/dns-query")));
                }
                RemoteDnsProtocol::Udp => {
                    let (addr, port) = req.remote_dns_server.clone().unwrap_or(("1.1.1.1".into(), 53));
                    servers.push(json!({ "address": addr, "port": port }));
                }
                _ => {
                    let (addr, port) = req.remote_dns_server.clone().unwrap_or(("1.1.1.1".into(), 53));
                    servers.push(json!({ "address": format!("tcp://{addr}"), "port": port }));
                }
            }
            if req.remote_dns_fake {
                servers.insert(0, json!("fakedns"));
            }
            dns_obj.insert("servers".into(), Value::Array(servers));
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

fn build_xray_outbound(node: &Node, tag: &str) -> Result<Value, CoreError> {
    let mut stream = Map::new();
    stream.insert("sockopt".into(), json!({ "mark": 255 }));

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
            _ => {
                stream.insert("network".into(), json!("raw"));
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
                    "endpoint": format!("{}:{}", node.address, node.port)
                }]
            });
            if let Some(res) = wg.reserved.as_deref().and_then(parse_wireguard_reserved) {
                s["reserved"] = json!(res);
            }
            ("wireguard", s)
        }
        Protocol::Socks => (
            "socks",
            json!({ "servers": [{ "address": node.address, "port": node.port }] }),
        ),
        Protocol::Http => (
            "http",
            json!({ "servers": [{ "address": node.address, "port": node.port }] }),
        ),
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
