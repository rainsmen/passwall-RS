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
    let clean = s
        .trim()
        .to_ascii_lowercase();
    let no_scheme = clean
        .split_once("://")
        .map(|(_, r)| r)
        .unwrap_or(&clean);
    let host_part = no_scheme.split('/').next().unwrap_or("");
    let host = if let Some(inner) = host_part.strip_prefix('[') {
        inner.split(']').next().unwrap_or("")
    } else {
        host_part.split(':').next().unwrap_or("")
    };
    host.starts_with("127.")
        || host.starts_with("10.")
        || host.starts_with("192.168.")
        || host == "::1"
        || host.starts_with("fc")
        || host.starts_with("fd")
        || host.starts_with("fe80")
        || (host.starts_with("172.")
            && host
                .split('.')
                .nth(1)
                .and_then(|o| o.parse::<u8>().ok())
                .is_some_and(|n| (16..=31).contains(&n)))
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
