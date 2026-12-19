pub mod singbox_common;
pub mod xray;

use base64::Engine;
use pw_model::{AppConfig, CoreType, RemoteDnsProtocol, StoreSnapshot, TcpProxyWay};
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum CoreError {
    #[error("node not found: {0}")]
    NodeNotFound(String),
    #[error("unsupported protocol {protocol:?} for core {core:?}")]
    UnsupportedProtocol { core: CoreType, protocol: String },
    #[error("invalid configuration: {0}")]
    InvalidConfig(String),
    #[error("JSON serialization failed: {0}")]
    Json(#[from] serde_json::Error),
}

#[derive(Debug, Clone, Default)]
pub struct CoreRunRequest {
    pub flag: String,
    pub node_id: Option<String>,
    pub redir_port: Option<u16>,
    pub tcp_proxy_way: TcpProxyWay,
    pub local_socks_address: Option<String>,
    pub local_socks_port: Option<u16>,
    pub local_socks_username: Option<String>,
    pub local_socks_password: Option<String>,
    pub local_http_address: Option<String>,
    pub local_http_port: Option<u16>,
    pub local_http_username: Option<String>,
    pub local_http_password: Option<String>,
    pub dns_listen_port: Option<u16>,
    pub direct_dns_udp: Option<(String, u16)>,
    pub direct_dns_tcp: Option<(String, u16)>,
    pub direct_dns_strategy: String,
    pub remote_dns_protocol: Option<RemoteDnsProtocol>,
    pub remote_dns_server: Option<(String, u16)>,
    pub remote_dns_doh: Option<String>,
    pub remote_dns_client_ip: Option<String>,
    pub remote_dns_strategy: String,
    pub remote_dns_fake: bool,
    pub remote_rewrite_ttl: u32,
    pub dns_cache: bool,
    pub dns_socks: Option<(String, u16)>,
    pub log_enabled: bool,
    pub log_level: String,
    pub log_file: String,
    pub srs_cache_dir: String,
    pub db_cache_dir: String,
}

#[derive(Debug, Clone, Default)]
pub struct ProtoProxyRequest {
    pub local_socks_address: Option<String>,
    pub local_socks_port: Option<u16>,
    pub local_socks_username: Option<String>,
    pub local_socks_password: Option<String>,
    pub local_http_address: Option<String>,
    pub local_http_port: Option<u16>,
    pub local_http_username: Option<String>,
    pub local_http_password: Option<String>,
    pub server_proto: String,
    pub server_address: String,
    pub server_port: u16,
    pub server_username: Option<String>,
    pub server_password: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GeneratedCoreConfig {
    pub config_text: String,
    pub direct_node_ids: Vec<String>,
    pub required_geosite_tags: Vec<String>,
    pub required_geoip_tags: Vec<String>,
}

pub trait CoreAdapter: Send + Sync {
    fn core_type(&self) -> CoreType;
    fn binary_path(&self, apps: &AppConfig) -> PathBuf;
    fn supports_redirect(&self) -> bool;
    fn supports_tproxy(&self) -> bool {
        true
    }
    fn check_args(&self, config_path: &Path) -> Vec<String>;
    fn run_args(&self, config_path: &Path) -> Vec<String>;
    fn generate_config(
        &self,
        req: &CoreRunRequest,
        snap: &StoreSnapshot,
    ) -> Result<GeneratedCoreConfig, CoreError>;
    fn generate_proto_config(&self, req: &ProtoProxyRequest) -> Result<String, CoreError>;
}

pub fn adapter_for(core: CoreType) -> Box<dyn CoreAdapter> {
    match core {
        CoreType::Tachyon => Box::new(singbox_common::TachyonAdapter),
        CoreType::SingBox => Box::new(singbox_common::SingBoxAdapter),
        CoreType::Xray => Box::new(xray::XrayAdapter),
        CoreType::Socks => Box::new(singbox_common::TachyonAdapter),
    }
}

pub fn is_ip(s: &str) -> bool {
    let trimmed = s.trim().trim_start_matches('[').trim_end_matches(']');
    trimmed.parse::<IpAddr>().is_ok()
}

pub fn is_hostname(s: &str) -> bool {
    let t = s.trim();
    !t.is_empty() && !is_ip(t) && t.contains('.')
}

pub fn is_local_ip(s: &str) -> bool {
    let clean = s.trim();
    let no_scheme = clean
        .split_once("://")
        .map(|(_, r)| r)
        .unwrap_or(clean);
    let host_part = no_scheme.split('/').next().unwrap_or("");
    let host = if let Some(inner) = host_part.strip_prefix('[') {
        inner.split(']').next().unwrap_or("")
    } else if host_part.parse::<IpAddr>().is_ok() {
        host_part
    } else if host_part.matches(':').count() == 1 {
        host_part.split(':').next().unwrap_or("")
    } else if let Some((h, _)) = host_part.rsplit_once('#') {
        h
    } else {
        host_part
    };
    match host.parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => {
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
        }
        Ok(IpAddr::V6(v6)) => {
            let seg0 = v6.segments()[0];
            v6.is_loopback()
                || (seg0 & 0xfe00) == 0xfc00 // fc00::/7 ULA
                || (seg0 & 0xffc0) == 0xfe80 // fe80::/10 link-local
        }
        Err(_) => false,
    }
}

#[cfg(test)]
mod unit_tests {
    use super::*;

    #[test]
    fn is_local_ip_handles_bare_ipv6_and_does_not_misclassify_hostnames() {
        assert!(is_local_ip("::1"));
        assert!(is_local_ip("[::1]:53"));
        assert!(is_local_ip("fd00::1"));
        assert!(is_local_ip("fe80::1"));
        assert!(is_local_ip("127.0.0.1:5353"));
        assert!(is_local_ip("192.168.30.1"));
        assert!(!is_local_ip("fdns.example.com"));
        assert!(!is_local_ip("https://fc.example.org/dns-query"));
        assert!(!is_local_ip("2001:4860:4860::8888"));
    }

    #[test]
    fn urltest_and_preproxy_cycles_return_error_and_duplicate_members_dedupe_tags() {
        use pw_model::{ChainProxy, Node, Protocol, StoreSnapshot, UrlTestConfig};

        // 1. Self-cycle URLTest must return Err(InvalidConfig) instead of stack overflow
        let mut snap = StoreSnapshot::default();
        snap.nodes.push(Node {
            id: "u_self".into(),
            protocol: Protocol::UrlTest,
            urltest: Some(UrlTestConfig {
                nodes: vec!["u_self".into()],
                ..Default::default()
            }),
            ..Default::default()
        });
        let req = CoreRunRequest {
            flag: "test".into(),
            node_id: Some("u_self".into()),
            ..Default::default()
        };
        assert!(adapter_for(CoreType::Tachyon).generate_config(&req, &snap).is_err());

        // 2. Preproxy A -> B -> A cycle must return Err(InvalidConfig)
        let mut snap2 = StoreSnapshot::default();
        snap2.nodes.push(Node {
            id: "a".into(),
            protocol: Protocol::Vless,
            address: "1.1.1.1".into(),
            port: 443,
            uuid: Some("11111111-1111-1111-1111-111111111111".into()),
            chain_proxy: Some(ChainProxy::Preproxy { node_id: "b".into() }),
            ..Default::default()
        });
        snap2.nodes.push(Node {
            id: "b".into(),
            protocol: Protocol::Vless,
            address: "2.2.2.2".into(),
            port: 443,
            uuid: Some("22222222-2222-2222-2222-222222222222".into()),
            chain_proxy: Some(ChainProxy::Preproxy { node_id: "a".into() }),
            ..Default::default()
        });
        let req2 = CoreRunRequest {
            flag: "test".into(),
            node_id: Some("a".into()),
            ..Default::default()
        };
        assert!(adapter_for(CoreType::Tachyon).generate_config(&req2, &snap2).is_err());

        // 3. Duplicate member `[m1, m1]` and shared member across two URLTest groups emit unique tags
        let mut snap3 = StoreSnapshot::default();
        snap3.nodes.push(Node {
            id: "m1".into(),
            protocol: Protocol::Vless,
            address: "1.1.1.1".into(),
            port: 443,
            uuid: Some("11111111-1111-1111-1111-111111111111".into()),
            ..Default::default()
        });
        snap3.nodes.push(Node {
            id: "ut1".into(),
            protocol: Protocol::UrlTest,
            urltest: Some(UrlTestConfig {
                nodes: vec!["m1".into(), "m1".into()],
                ..Default::default()
            }),
            ..Default::default()
        });
        snap3.nodes.push(Node {
            id: "ut2".into(),
            protocol: Protocol::UrlTest,
            urltest: Some(UrlTestConfig {
                nodes: vec!["ut1".into(), "m1".into()],
                ..Default::default()
            }),
            ..Default::default()
        });
        let req3 = CoreRunRequest {
            flag: "test".into(),
            node_id: Some("ut2".into()),
            ..Default::default()
        };
        let generated = adapter_for(CoreType::Tachyon).generate_config(&req3, &snap3).unwrap();
        let val: serde_json::Value = serde_json::from_str(&generated.config_text).unwrap();
        let tags: Vec<&str> = val["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|o| o.get("tag").and_then(|t| t.as_str()))
            .collect();
        let unique: std::collections::HashSet<&str> = tags.iter().copied().collect();
        assert_eq!(tags.len(), unique.len(), "duplicate outbound tags found: {tags:?}");
    }

    #[test]
    fn xray_shunt_emits_default_fallback_conditions_chain_proxy_and_rejects_invert() {
        use pw_model::{ChainProxy, Node, Protocol, ShuntConfig, ShuntRule, ShuntRuleTarget, StoreSnapshot};
        use std::collections::BTreeMap;

        let mut snap = StoreSnapshot::default();
        snap.nodes.push(Node {
            id: "pre".into(),
            protocol: Protocol::Vless,
            address: "1.1.1.1".into(),
            port: 443,
            uuid: Some("11111111-1111-1111-1111-111111111111".into()),
            ..Default::default()
        });
        snap.nodes.push(Node {
            id: "target".into(),
            protocol: Protocol::Vless,
            address: "2.2.2.2".into(),
            port: 443,
            uuid: Some("22222222-2222-2222-2222-222222222222".into()),
            chain_proxy: Some(ChainProxy::Preproxy { node_id: "pre".into() }),
            ..Default::default()
        });
        let mut rules_map = BTreeMap::new();
        rules_map.insert("r1".into(), ShuntRuleTarget { target: "target".into(), ..Default::default() });
        snap.nodes.push(Node {
            id: "sh".into(),
            protocol: Protocol::Shunt,
            shunt: Some(ShuntConfig {
                default_node: "_direct".into(),
                rules: rules_map,
                ..Default::default()
            }),
            ..Default::default()
        });
        snap.shunt_rules.push(ShuntRule {
            id: "r1".into(),
            source: vec!["192.168.1.50/32".into()],
            protocol: vec!["tls".into()],
            inbound: vec!["tproxy".into()],
            domain_list: vec!["example.com".into()],
            ..Default::default()
        });

        let req = CoreRunRequest {
            flag: "test".into(),
            node_id: Some("sh".into()),
            ..Default::default()
        };
        let generated = adapter_for(CoreType::Xray).generate_config(&req, &snap).unwrap();
        let val: serde_json::Value = serde_json::from_str(&generated.config_text).unwrap();
        let rr = val["routing"]["rules"].as_array().unwrap();
        assert_eq!(rr[0]["source"][0], "192.168.1.50/32");
        assert_eq!(rr[0]["protocol"][0], "tls");
        assert_eq!(rr[0]["inboundTag"][0], "tproxy");
        assert_eq!(rr.last().unwrap()["outboundTag"], "direct");
        let target_ob = val["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["tag"] == "shunt-r1")
            .unwrap();
        assert_eq!(target_ob["streamSettings"]["sockopt"]["dialerProxy"], "pre-pre");

        // Unsupported `invert = true` must be explicitly rejected
        snap.shunt_rules[0].invert = true;
        assert!(adapter_for(CoreType::Xray).generate_config(&req, &snap).is_err());

        // Issue 11: inbound "socks" maps to "socks-in", remote_dns_strategy emits queryStrategy, Socks auth emits users
        snap.shunt_rules[0].invert = false;
        snap.shunt_rules[0].inbound = vec!["socks".into()];
        let mut req_dns = req.clone();
        req_dns.dns_listen_port = Some(15363);
        req_dns.remote_dns_strategy = "UseIPv4".into();
        let gen2 = adapter_for(CoreType::Xray).generate_config(&req_dns, &snap).unwrap();
        let val2: serde_json::Value = serde_json::from_str(&gen2.config_text).unwrap();
        assert_eq!(val2["dns"]["queryStrategy"], "UseIPv4");
        let r_rule = val2["routing"]["rules"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r.get("outboundTag").and_then(|v| v.as_str()) == Some("shunt-r1"))
            .unwrap();
        assert_eq!(r_rule["inboundTag"][0], "socks-in");

        // Socks auth emits users
        let mut snap_socks = StoreSnapshot::default();
        snap_socks.nodes.push(Node {
            id: "s1".into(),
            protocol: Protocol::Socks,
            address: "1.2.3.4".into(),
            port: 1080,
            username: Some("alice".into()),
            password: Some("secret".into()),
            ..Default::default()
        });
        let gs = adapter_for(CoreType::Xray)
            .generate_config(
                &CoreRunRequest {
                    flag: "t".into(),
                    node_id: Some("s1".into()),
                    ..Default::default()
                },
                &snap_socks,
            )
            .unwrap();
        let vs: serde_json::Value = serde_json::from_str(&gs.config_text).unwrap();
        assert_eq!(vs["outbounds"][0]["settings"]["servers"][0]["users"][0]["user"], "alice");
    }

    #[test]
    fn urltest_with_landing_chain_emits_landing_outbound_as_final() {
        use pw_model::{ChainProxy, Node, Protocol, StoreSnapshot, UrlTestConfig};

        let mut snap = StoreSnapshot::default();
        snap.nodes.push(Node {
            id: "a".into(),
            protocol: Protocol::Vless,
            address: "1.1.1.1".into(),
            port: 443,
            uuid: Some("11111111-1111-1111-1111-111111111111".into()),
            ..Default::default()
        });
        snap.nodes.push(Node {
            id: "b".into(),
            remarks: "Land".into(),
            protocol: Protocol::Vless,
            address: "2.2.2.2".into(),
            port: 443,
            uuid: Some("22222222-2222-2222-2222-222222222222".into()),
            ..Default::default()
        });
        snap.nodes.push(Node {
            id: "u".into(),
            protocol: Protocol::UrlTest,
            urltest: Some(UrlTestConfig {
                nodes: vec!["a".into()],
                ..Default::default()
            }),
            chain_proxy: Some(ChainProxy::Landing { node_id: "b".into() }),
            ..Default::default()
        });
        let generated = adapter_for(CoreType::Tachyon)
            .generate_config(
                &CoreRunRequest {
                    flag: "t".into(),
                    node_id: Some("u".into()),
                    ..Default::default()
                },
                &snap,
            )
            .unwrap();
        let v: serde_json::Value = serde_json::from_str(&generated.config_text).unwrap();
        let final_tag = v["route"]["final"].as_str().unwrap();
        assert!(final_tag.contains("urltest-u -> b:Land"), "unexpected final tag: {final_tag}");
        let land_ob = v["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["tag"] == final_tag)
            .expect("landing outbound must exist");
        assert_eq!(land_ob["detour"], "urltest-u");
    }
}

#[derive(Debug, Clone)]
pub struct ParsedDoh {
    pub hostname: String,
    pub port: u16,
    pub path: String,
    pub hostip: Option<String>,
}

pub fn parse_doh(raw: &str) -> Option<ParsedDoh> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let (url_part, ip_part) = match trimmed.split_once(',') {
        Some((u, ip)) => (u.trim(), Some(ip.trim())),
        None => (trimmed, None),
    };
    let rest = url_part
        .strip_prefix("https://")
        .or_else(|| url_part.strip_prefix("http://"))
        .unwrap_or(url_part);
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], rest[idx..].to_string()),
        None => (rest, "/dns-query".to_string()),
    };
    let (hostname, port) = if let Some(inner) = authority.strip_prefix('[') {
        let (h, rem) = inner.split_once(']')?;
        let p = rem
            .strip_prefix(':')
            .and_then(|v| v.parse().ok())
            .unwrap_or(443);
        (h.to_string(), p)
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        if let Ok(port_num) = p.parse::<u16>() {
            (h.to_string(), port_num)
        } else {
            (authority.to_string(), 443)
        }
    } else {
        (authority.to_string(), 443)
    };
    let hostip = ip_part.filter(|ip| is_ip(ip)).map(str::to_string);
    Some(ParsedDoh {
        hostname,
        port,
        path,
        hostip,
    })
}

pub fn normalize_duration(input: Option<&str>, default: &str) -> String {
    let Some(raw) = input.map(str::trim).filter(|s| !s.is_empty()) else {
        return default.to_string();
    };
    if raw.chars().all(|c| c.is_ascii_digit()) {
        return format!("{raw}s");
    }
    raw.to_string()
}

/// Convert Xray hex SHA256 fingerprint (64 hex chars, optional `:`) to standard Base64 for sing-box/tachyon.
pub fn sha256_hex_to_base64(raw: &str) -> String {
    let trimmed = raw.trim();
    if let Ok(decoded) = base64::engine::general_purpose::STANDARD.decode(trimmed) {
        if decoded.len() == 32 {
            return trimmed.to_string();
        }
    }
    let hex: String = trimmed.chars().filter(|c| *c != ':').collect();
    if hex.len() != 64 || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
        return trimmed.to_string();
    }
    let mut bytes = Vec::with_capacity(32);
    for i in (0..64).step_by(2) {
        if let Ok(b) = u8::from_str_radix(&hex[i..i + 2], 16) {
            bytes.push(b);
        }
    }
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

pub fn parse_wireguard_reserved(raw: &str) -> Option<Vec<u8>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.chars().all(|c| c.is_ascii_digit() || c == ',' || c == ' ') {
        let bytes: Vec<u8> = trimmed
            .split(',')
            .filter_map(|p| p.trim().parse::<u8>().ok())
            .collect();
        return if bytes.is_empty() { None } else { Some(bytes) };
    }
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(trimmed)
        .or_else(|_| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(trimmed))
        .ok()?;
    if decoded.is_empty() { None } else { Some(decoded) }
}
