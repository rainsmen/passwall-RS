use crate::{
    AclRule, AmneziaWgConfig, ChainProxy, CoreType, DnsMode, DnsShunt, EchConfig, GlobalConfig,
    Hysteria2Config, MasqueConfig, ModelError, MuxConfig, NaiveConfig, Node, NodeDnsResolver,
    PluginConfig, Protocol, RealityConfig, RemoteDnsProtocol, ShadowTlsConfig, ShuntConfig,
    ShuntRule, ShuntRuleTarget, SocksService, StoreSnapshot, Subscription, TachyonVariant,
    TcpProxyWay, TlsConfig, TransportConfig, TuicConfig, UrlTestConfig, WireguardConfig,
    XmuxConfig,
};
use serde::Serialize;
use std::collections::{BTreeMap, HashSet};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ImportMode {
    Merge,
    Replace,
}

impl ImportMode {
    pub fn parse(raw: &str) -> Result<Self, ModelError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "merge" => Ok(Self::Merge),
            "replace" => Ok(Self::Replace),
            other => Err(ModelError::Invalid(format!(
                "unknown import mode '{other}'; expected 'merge' or 'replace'"
            ))),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Merge => "merge",
            Self::Replace => "replace",
        }
    }
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct UciImportReport {
    pub global_fields: usize,
    pub nodes: usize,
    pub nodes_skipped: usize,
    pub shunt_rules: usize,
    pub acls: usize,
    pub socks: usize,
    pub subscriptions: usize,
    pub skipped_reasons: Vec<String>,
    pub invalid_refs: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct CollectionDiff {
    pub added: usize,
    pub updated: usize,
    pub removed: usize,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct UciImportPreview {
    pub mode: &'static str,
    pub nodes: CollectionDiff,
    pub shunt_rules: CollectionDiff,
    pub acls: CollectionDiff,
    pub socks: CollectionDiff,
    pub subscriptions: CollectionDiff,
}

#[derive(Debug, Clone)]
pub struct UciSection {
    pub section_type: String,
    pub name: String,
    pub options: BTreeMap<String, String>,
    pub lists: BTreeMap<String, Vec<String>>,
}

/// Parse an OpenWrt UCI config file (handling multi-line single/double quoted values).
pub fn parse_uci(input: &str) -> Result<Vec<UciSection>, ModelError> {
    let mut sections: Vec<UciSection> = Vec::new();
    let bytes = input.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    let mut anon_counter = 0usize;

    let skip_ws_inline = |idx: &mut usize| {
        while *idx < len && matches!(bytes[*idx], b' ' | b'\t') {
            *idx += 1;
        }
    };

    let read_token = |idx: &mut usize| -> Option<String> {
        skip_ws_inline(idx);
        if *idx >= len || matches!(bytes[*idx], b'\n' | b'\r' | b'#') {
            return None;
        }
        let q = bytes[*idx];
        if q == b'\'' || q == b'"' {
            *idx += 1;
            let mut out = String::new();
            while *idx < len {
                let c = bytes[*idx];
                if q == b'"' && c == b'\\' && *idx + 1 < len {
                    *idx += 1;
                    let ch = input[*idx..].chars().next().unwrap();
                    out.push(ch);
                    *idx += ch.len_utf8();
                    continue;
                }
                if c == q {
                    *idx += 1;
                    break;
                }
                // Preserve UTF-8 characters cleanly.
                let ch = input[*idx..].chars().next().unwrap();
                out.push(ch);
                *idx += ch.len_utf8();
            }
            Some(out)
        } else {
            let start = *idx;
            while *idx < len && !matches!(bytes[*idx], b' ' | b'\t' | b'\n' | b'\r' | b'#') {
                *idx += 1;
            }
            Some(input[start..*idx].to_string())
        }
    };

    while i < len {
        skip_ws_inline(&mut i);
        if i >= len {
            break;
        }
        if bytes[i] == b'\n' || bytes[i] == b'\r' {
            i += 1;
            continue;
        }
        if bytes[i] == b'#' {
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        let Some(kw) = read_token(&mut i) else {
            i += 1;
            continue;
        };
        match kw.as_str() {
            "config" => {
                let stype = read_token(&mut i).unwrap_or_default();
                let name = read_token(&mut i).unwrap_or_else(|| {
                    anon_counter += 1;
                    format!("cfg{anon_counter:04}")
                });
                sections.push(UciSection {
                    section_type: stype,
                    name,
                    options: BTreeMap::new(),
                    lists: BTreeMap::new(),
                });
            }
            "option" => {
                let key = read_token(&mut i);
                let val = read_token(&mut i).unwrap_or_default();
                if let (Some(sec), Some(k)) = (sections.last_mut(), key) {
                    sec.options.insert(k, val);
                }
            }
            "list" => {
                let key = read_token(&mut i);
                let val = read_token(&mut i).unwrap_or_default();
                if let (Some(sec), Some(k)) = (sections.last_mut(), key) {
                    sec.lists.entry(k).or_default().push(val);
                }
            }
            _ => {}
        }
        // Skip remainder of line
        while i < len && bytes[i] != b'\n' {
            i += 1;
        }
    }

    Ok(sections)
}

fn opt<'a>(s: &'a UciSection, key: &str) -> Option<&'a str> {
    s.options.get(key).map(|v| v.as_str()).filter(|v| !v.is_empty())
}

fn opt_bool(s: &UciSection, key: &str, default: bool) -> bool {
    match opt(s, key) {
        Some("1" | "true") => true,
        Some("0" | "false") => false,
        _ => default,
    }
}

fn opt_node_ref(sec: &UciSection, key: &str) -> Option<String> {
    opt(sec, key)
        .filter(|v| !v.eq_ignore_ascii_case("nil"))
        .map(str::to_string)
}

fn count_known_global_fields(sec: &UciSection) -> usize {
    let known_opts: &[&str] = match sec.section_type.as_str() {
        "global" => &[
            "enabled", "node", "node_socks_port", "node_socks_bind_local", "socks_enabled",
            "acl_enable", "dns_shunt", "dns_mode", "v2ray_dns_mode", "direct_dns_mode",
            "direct_dns", "remote_dns", "remote_dns_doh", "remote_dns_client_ip",
            "remote_fakedns", "remote_rewrite_ttl", "filter_proxy_ipv6", "dns_redirect",
            "chinadns_ng_default_tag", "use_default_dns", "force_https_soa", "proxy_mode_preset",
            "use_direct_list", "use_proxy_list", "use_block_list", "use_gfw_list", "chn_list",
            "tcp_proxy_mode", "udp_proxy_mode", "localhost_proxy", "client_proxy", "log_node",
            "loglevel", "log_chinadns_ng",
        ],
        "global_forwarding" => &[
            "tcp_proxy_way", "ipv6_tproxy", "lan_ip_direct", "tcp_no_redir_ports",
            "udp_no_redir_ports", "tcp_proxy_drop_ports", "udp_proxy_drop_ports",
            "tcp_redir_ports", "udp_redir_ports",
        ],
        "global_app" => &[
            "tachyon_file", "tachyon_variant", "tachyon_prerelease", "sing_box_file",
            "xray_file", "geoview_file", "gh_proxy_url",
        ],
        "global_singbox" | "global_tachyon" => &["fragment", "record_fragment"],
        "global_rules" => &["v2ray_location_asset", "geoip_url", "geosite_url"],
        "global_subscribe" => &[
            "filter_keyword_mode", "ss_type", "trojan_type", "vmess_type", "vless_type",
            "hysteria2_type", "other_type",
        ],
        _ => &[],
    };
    let known_lists: &[&str] = match sec.section_type.as_str() {
        "global_rules" => &["gfwlist_url", "chnroute_url", "chnroute6_url", "chnlist_url"],
        "global_subscribe" => &["filter_discard_list", "filter_keep_list"],
        _ => &[],
    };
    let mut n = 0usize;
    for k in known_opts {
        if opt(sec, k).is_some() {
            n += 1;
        }
    }
    for k in known_lists {
        if sec.lists.get(*k).is_some_and(|l| l.iter().any(|s| !s.trim().is_empty())) {
            n += 1;
        }
    }
    n
}

fn split_lines(text: &str) -> Vec<String> {
    text.lines()
        .map(|l| l.trim())
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(|l| l.to_string())
        .collect()
}

fn split_csv(text: &str) -> Vec<String> {
    text.split(',')
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string())
        .collect()
}

/// Convert a legacy OpenWrt `/etc/config/passwall` text into a `StoreSnapshot`.
/// Rejects empty files, unrelated UCI configs, and bare section headers containing no
/// importable settings or objects so an accidental empty import can never wipe data.
pub fn import_uci_str(input: &str) -> Result<StoreSnapshot, ModelError> {
    import_uci_str_with_report(input).map(|(snap, _)| snap)
}

pub fn import_uci_str_with_report(
    input: &str,
) -> Result<(StoreSnapshot, UciImportReport), ModelError> {
    if input.trim().is_empty() {
        return Err(ModelError::Invalid(
            "UCI input is empty; refusing to import empty configuration".into(),
        ));
    }
    let sections = parse_uci(input)?;
    let mut recognized_sections = 0usize;
    let mut global_fields = 0usize;
    let mut nodes_skipped = 0usize;
    let mut skipped_reasons: Vec<String> = Vec::new();
    let mut invalid_refs: Vec<String> = Vec::new();
    let mut config = GlobalConfig::with_defaults();
    let mut nodes = Vec::new();
    let mut shunt_rules = Vec::new();
    let mut acls = Vec::new();
    let mut socks = Vec::new();
    let mut subscriptions = Vec::new();

    // Collect shunt rule IDs first so shunt node conversion knows which options are rule mappings.
    let mut shunt_rule_ids = Vec::new();
    for sec in &sections {
        if sec.section_type == "shunt_rules" {
            shunt_rule_ids.push(sec.name.clone());
        }
        if matches!(
            sec.section_type.as_str(),
            "global"
                | "global_forwarding"
                | "global_app"
                | "global_rules"
                | "global_subscribe"
                | "global_singbox"
                | "global_tachyon"
                | "shunt_rules"
                | "nodes"
                | "acl_rule"
                | "socks"
                | "subscribe_list"
        ) {
            recognized_sections += 1;
            if sec.section_type.starts_with("global") {
                let field_count = count_known_global_fields(sec);
                if field_count == 0 {
                    skipped_reasons.push(format!(
                        "section '{}' ({}) has no recognized non-empty options",
                        sec.name, sec.section_type
                    ));
                } else {
                    global_fields += field_count;
                }
            }
        }
    }

    if recognized_sections == 0 {
        return Err(ModelError::Invalid(
            "UCI input contains no valid PassWall sections; refusing to import".into(),
        ));
    }

    for sec in &sections {
        match sec.section_type.as_str() {
            "global" => {
                config.enabled = opt_bool(sec, "enabled", false);
                config.node = opt_node_ref(sec, "node");
                if let Some(p) = opt(sec, "node_socks_port").and_then(|v| v.parse().ok()) {
                    config.node_socks_port = p;
                }
                config.node_socks_bind_local = opt_bool(sec, "node_socks_bind_local", true);
                config.socks_enabled = opt_bool(sec, "socks_enabled", false);
                config.acl_enable = opt_bool(sec, "acl_enable", false);

                config.dns.shunt = match opt(sec, "dns_shunt") {
                    Some("dnsmasq") => DnsShunt::Dnsmasq,
                    _ => DnsShunt::ChinadnsNg,
                };
                config.dns.mode = match opt(sec, "dns_mode") {
                    Some("tachyon") => DnsMode::Tachyon,
                    Some("sing-box") => DnsMode::SingBox,
                    Some("xray") => DnsMode::Xray,
                    Some("udp") => DnsMode::Udp,
                    Some("dns2socks") => DnsMode::Dns2socks,
                    _ => DnsMode::Tcp,
                };
                config.dns.remote_protocol = match opt(sec, "v2ray_dns_mode") {
                    Some("udp") => RemoteDnsProtocol::Udp,
                    Some("doh") => RemoteDnsProtocol::Doh,
                    Some("http3") => RemoteDnsProtocol::Http3,
                    Some("tls") => RemoteDnsProtocol::Tls,
                    Some("quic") => RemoteDnsProtocol::Quic,
                    _ => RemoteDnsProtocol::Tcp,
                };
                if let Some(v) = opt(sec, "direct_dns_mode") {
                    config.dns.direct_mode = v.into();
                }
                if let Some(v) = opt(sec, "direct_dns") {
                    config.dns.direct_dns = v.into();
                }
                if let Some(v) = opt(sec, "remote_dns") {
                    config.dns.remote_dns = v.into();
                }
                if let Some(v) = opt(sec, "remote_dns_doh") {
                    config.dns.remote_dns_doh = v.into();
                }
                config.dns.remote_dns_client_ip = opt(sec, "remote_dns_client_ip").map(str::to_string);
                config.dns.remote_fakedns = opt_bool(sec, "remote_fakedns", false);
                if let Some(v) = opt(sec, "remote_rewrite_ttl").and_then(|v| v.parse().ok()) {
                    config.dns.remote_rewrite_ttl = v;
                }
                config.dns.filter_proxy_ipv6 = opt_bool(sec, "filter_proxy_ipv6", true);
                config.dns.dns_redirect = opt_bool(sec, "dns_redirect", true);
                if let Some(v) = opt(sec, "chinadns_ng_default_tag") {
                    config.dns.chinadns_default_tag = v.into();
                }
                if let Some(v) = opt(sec, "use_default_dns") {
                    config.dns.use_default_dns = v.into();
                }
                config.dns.force_https_soa = opt_bool(sec, "force_https_soa", false);

                if let Some(v) = opt(sec, "proxy_mode_preset") {
                    config.proxy.preset = v.into();
                }
                config.proxy.use_direct_list = opt_bool(sec, "use_direct_list", true);
                config.proxy.use_proxy_list = opt_bool(sec, "use_proxy_list", true);
                config.proxy.use_block_list = opt_bool(sec, "use_block_list", true);
                config.proxy.use_gfw_list = opt_bool(sec, "use_gfw_list", true);
                if let Some(v) = opt(sec, "chn_list") {
                    config.proxy.chn_list = v.into();
                }
                if let Some(v) = opt(sec, "tcp_proxy_mode") {
                    config.proxy.tcp_proxy_mode = v.into();
                }
                if let Some(v) = opt(sec, "udp_proxy_mode") {
                    config.proxy.udp_proxy_mode = v.into();
                }
                config.proxy.localhost_proxy = opt_bool(sec, "localhost_proxy", true);
                config.proxy.client_proxy = opt_bool(sec, "client_proxy", true);

                config.logging.log_node = opt_bool(sec, "log_node", false);
                if let Some(v) = opt(sec, "loglevel") {
                    config.logging.loglevel = v.into();
                }
                config.logging.log_chinadns_ng = opt_bool(sec, "log_chinadns_ng", false);
            }
            "global_forwarding" => {
                config.forwarding.tcp_proxy_way = match opt(sec, "tcp_proxy_way") {
                    Some("redirect") => TcpProxyWay::Redirect,
                    _ => TcpProxyWay::Tproxy,
                };
                config.forwarding.ipv6_tproxy = opt_bool(sec, "ipv6_tproxy", false);
                config.forwarding.lan_ip_direct = opt_bool(sec, "lan_ip_direct", true);
                if let Some(v) = opt(sec, "tcp_no_redir_ports") {
                    config.forwarding.tcp_no_redir_ports = v.into();
                }
                if let Some(v) = opt(sec, "udp_no_redir_ports") {
                    config.forwarding.udp_no_redir_ports = v.into();
                }
                if let Some(v) = opt(sec, "tcp_proxy_drop_ports") {
                    config.forwarding.tcp_proxy_drop_ports = v.into();
                }
                if let Some(v) = opt(sec, "udp_proxy_drop_ports") {
                    config.forwarding.udp_proxy_drop_ports = v.into();
                }
                if let Some(v) = opt(sec, "tcp_redir_ports") {
                    config.forwarding.tcp_redir_ports = v.into();
                }
                if let Some(v) = opt(sec, "udp_redir_ports") {
                    config.forwarding.udp_redir_ports = v.into();
                }
            }
            "global_app" => {
                if let Some(v) = opt(sec, "tachyon_file") {
                    config.apps.tachyon_file = v.into();
                }
                if let Some(v) = opt(sec, "tachyon_variant") {
                    config.apps.tachyon_variant = match v {
                        "standard" => TachyonVariant::Standard,
                        "perf" => TachyonVariant::Perf,
                        _ => TachyonVariant::Light,
                    };
                }
                config.apps.tachyon_prerelease = opt_bool(sec, "tachyon_prerelease", false);
                if let Some(v) = opt(sec, "sing_box_file") {
                    config.apps.sing_box_file = v.into();
                }
                if let Some(v) = opt(sec, "xray_file") {
                    config.apps.xray_file = v.into();
                }
                if let Some(v) = opt(sec, "geoview_file") {
                    config.apps.geoview_file = v.into();
                }
                if let Some(v) = opt(sec, "gh_proxy_url") {
                    config.apps.gh_proxy_url = v.into();
                }
            }
            "global_singbox" => {
                config.tls_fragment.singbox_fragment = opt_bool(sec, "fragment", false);
                config.tls_fragment.singbox_record_fragment = opt_bool(sec, "record_fragment", false);
            }
            "global_tachyon" => {
                config.tls_fragment.tachyon_fragment = opt_bool(sec, "fragment", false);
                config.tls_fragment.tachyon_record_fragment = opt_bool(sec, "record_fragment", false);
            }
            "global_rules" => {
                if let Some(v) = opt(sec, "v2ray_location_asset") {
                    config.rules.v2ray_location_asset = v.trim_end_matches('/').into();
                }
                if let Some(list) = sec.lists.get("gfwlist_url") {
                    config.rules.gfwlist_url = list.clone();
                }
                if let Some(list) = sec.lists.get("chnroute_url") {
                    config.rules.chnroute_url = list.clone();
                }
                if let Some(list) = sec.lists.get("chnroute6_url") {
                    config.rules.chnroute6_url = list.clone();
                }
                if let Some(list) = sec.lists.get("chnlist_url") {
                    config.rules.chnlist_url = list.clone();
                }
                if let Some(v) = opt(sec, "geoip_url") {
                    config.rules.geoip_url = v.into();
                }
                if let Some(v) = opt(sec, "geosite_url") {
                    config.rules.geosite_url = v.into();
                }
            }
            "global_subscribe" => {
                config.subscribe.filter_keyword_mode = opt(sec, "filter_keyword_mode")
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(0);
                if let Some(l) = sec.lists.get("filter_discard_list") {
                    config.subscribe.filter_discard_list = l.clone();
                }
                if let Some(l) = sec.lists.get("filter_keep_list") {
                    config.subscribe.filter_keep_list = l.clone();
                }
                config.subscribe.ss_type = opt(sec, "ss_type").map(str::to_string);
                config.subscribe.trojan_type = opt(sec, "trojan_type").map(str::to_string);
                config.subscribe.vmess_type = opt(sec, "vmess_type").map(str::to_string);
                config.subscribe.vless_type = opt(sec, "vless_type").map(str::to_string);
                config.subscribe.hysteria2_type = opt(sec, "hysteria2_type").map(str::to_string);
                config.subscribe.other_type = opt(sec, "other_type").map(str::to_string);
            }
            "shunt_rules" => {
                let has_valid = opt(sec, "domain_list").is_some()
                    || opt(sec, "ip_list").is_some()
                    || opt(sec, "port").is_some()
                    || opt(sec, "network").is_some()
                    || opt(sec, "protocol").is_some()
                    || opt(sec, "inbound").is_some()
                    || opt(sec, "source").is_some()
                    || opt(sec, "remarks").is_some();
                if !has_valid {
                    skipped_reasons.push(format!("shunt_rules '{}': no recognized options", sec.name));
                    continue;
                }
                shunt_rules.push(ShuntRule {
                    id: sec.name.clone(),
                    remarks: opt(sec, "remarks").unwrap_or(&sec.name).into(),
                    group: opt(sec, "group").map(str::to_string),
                    network: opt(sec, "network").map(str::to_string),
                    protocol: opt(sec, "protocol")
                        .map(|v| v.split_whitespace().map(str::to_string).collect())
                        .unwrap_or_default(),
                    inbound: opt(sec, "inbound")
                        .map(|v| v.split_whitespace().map(str::to_string).collect())
                        .unwrap_or_default(),
                    source: opt(sec, "source")
                        .map(|v| v.split_whitespace().map(str::to_string).collect())
                        .unwrap_or_default(),
                    port: opt(sec, "port").map(str::to_string),
                    domain_list: opt(sec, "domain_list").map(split_lines).unwrap_or_default(),
                    ip_list: opt(sec, "ip_list").map(split_lines).unwrap_or_default(),
                    invert: opt_bool(sec, "invert", false),
                });
            }
            "nodes" => {
                if let Some(node) = uci_to_node(sec, &shunt_rule_ids) {
                    nodes.push(node);
                } else {
                    nodes_skipped += 1;
                    let raw_type = opt(sec, "type").unwrap_or("<missing>");
                    let raw_proto = opt(sec, "protocol").unwrap_or("<missing>");
                    skipped_reasons.push(format!(
                        "node '{}': unsupported or incomplete type='{raw_type}' protocol='{raw_proto}'",
                        sec.name
                    ));
                }
            }
            "acl_rule" => {
                let sources: Vec<String> = opt(sec, "sources")
                    .map(|v| v.split_whitespace().map(str::to_string).collect())
                    .or_else(|| sec.lists.get("sources").cloned())
                    .unwrap_or_default();
                let has_valid = !sources.is_empty()
                    || opt(sec, "mode").is_some()
                    || opt(sec, "interface").is_some()
                    || opt_node_ref(sec, "node").is_some()
                    || opt(sec, "enabled").is_some();
                if !has_valid {
                    skipped_reasons.push(format!("acl_rule '{}': no recognized options", sec.name));
                    continue;
                }
                acls.push(AclRule {
                    id: sec.name.clone(),
                    enabled: opt_bool(sec, "enabled", false),
                    remarks: opt(sec, "remarks").unwrap_or(&sec.name).into(),
                    interface: opt(sec, "interface").map(str::to_string),
                    sources,
                    mode: opt(sec, "mode").unwrap_or("1").into(),
                    use_global_config: opt_bool(sec, "use_global_config", false),
                    node: opt_node_ref(sec, "node"),
                    dns_shunt: opt(sec, "dns_shunt").map(str::to_string),
                    dns_mode: opt(sec, "dns_mode").map(str::to_string),
                    remote_dns_protocol: opt(sec, "v2ray_dns_mode").map(str::to_string),
                    remote_dns: opt(sec, "remote_dns").map(str::to_string),
                    remote_dns_doh: opt(sec, "remote_dns_doh").map(str::to_string),
                    remote_fakedns: opt_bool(sec, "remote_fakedns", false),
                    remote_rewrite_ttl: opt(sec, "remote_rewrite_ttl").and_then(|v| v.parse().ok()),
                    filter_proxy_ipv6: opt_bool(sec, "filter_proxy_ipv6", false),
                    tcp_no_redir_ports: opt(sec, "tcp_no_redir_ports").map(str::to_string),
                    udp_no_redir_ports: opt(sec, "udp_no_redir_ports").map(str::to_string),
                    tcp_proxy_drop_ports: opt(sec, "tcp_proxy_drop_ports").map(str::to_string),
                    udp_proxy_drop_ports: opt(sec, "udp_proxy_drop_ports").map(str::to_string),
                    tcp_redir_ports: opt(sec, "tcp_redir_ports").map(str::to_string),
                    udp_redir_ports: opt(sec, "udp_redir_ports").map(str::to_string),
                });
            }
            "socks" => {
                let node_ref = opt_node_ref(sec, "node");
                let port_opt = opt(sec, "port").and_then(|v| v.parse::<u16>().ok()).filter(|&p| p > 0);
                let http_port_opt = opt(sec, "http_port").and_then(|v| v.parse::<u16>().ok());
                if node_ref.is_none() && port_opt.is_none() && http_port_opt.is_none() {
                    skipped_reasons.push(format!("socks '{}': missing node/port options", sec.name));
                    continue;
                }
                socks.push(SocksService {
                    id: sec.name.clone(),
                    enabled: opt_bool(sec, "enabled", false),
                    node: node_ref.unwrap_or_default(),
                    bind_local: opt_bool(sec, "bind_local", false),
                    port: port_opt.unwrap_or(1080),
                    http_port: http_port_opt.unwrap_or(0),
                    log: opt_bool(sec, "log", false),
                });
            }
            "subscribe_list" => {
                let Some(url) = opt(sec, "url") else {
                    skipped_reasons.push(format!("subscribe_list '{}': missing url", sec.name));
                    continue;
                };
                subscriptions.push(Subscription {
                    id: sec.name.clone(),
                    remark: opt(sec, "remark").unwrap_or(&sec.name).into(),
                    url: url.into(),
                    allow_insecure: opt(sec, "allowInsecure").map(|v| v == "1"),
                    user_agent: opt(sec, "user_agent").map(str::to_string),
                    access_mode: opt(sec, "access_mode").map(str::to_string),
                    filter_keyword_mode: opt(sec, "filter_keyword_mode").and_then(|v| v.parse().ok()),
                    filter_discard_list: sec.lists.get("filter_discard_list").cloned().unwrap_or_default(),
                    filter_keep_list: sec.lists.get("filter_keep_list").cloned().unwrap_or_default(),
                    ss_type: opt(sec, "ss_type").map(str::to_string),
                    trojan_type: opt(sec, "trojan_type").map(str::to_string),
                    vmess_type: opt(sec, "vmess_type").map(str::to_string),
                    vless_type: opt(sec, "vless_type").map(str::to_string),
                    hysteria2_type: opt(sec, "hysteria2_type").map(str::to_string),
                    other_type: opt(sec, "other_type").map(str::to_string),
                    rem_traffic: opt(sec, "rem_traffic").map(str::to_string),
                    expired_date: opt(sec, "expired_date").map(str::to_string),
                    md5: opt(sec, "md5").map(str::to_string),
                });
            }
            _ => {}
        }
    }

    let importable_total = global_fields
        + nodes.len()
        + shunt_rules.len()
        + acls.len()
        + socks.len()
        + subscriptions.len();
    if importable_total == 0 {
        let detail = if skipped_reasons.is_empty() {
            String::new()
        } else {
            format!(" ({})", skipped_reasons.join("; "))
        };
        return Err(ModelError::Invalid(format!(
            "UCI input contains no importable PassWall settings or entries{detail}; refusing to import"
        )));
    }

    // Reject self-referential or cyclic node graphs (URLTest / Balancing / Preproxy / Shunt) upfront
    crate::validate_nodes_graph(&nodes).map_err(ModelError::Invalid)?;

    // Validate active node and component node references
    let node_ids: HashSet<&str> = nodes.iter().map(|n| n.id.as_str()).collect();
    if let Some(ref active_id) = config.node {
        if !active_id.is_empty()
            && active_id != "nil"
            && !node_ids.contains(active_id.as_str())
        {
            invalid_refs.push(format!("global.node -> '{active_id}' not found in imported nodes"));
            if !nodes.is_empty() {
                config.node = None;
            }
        }
    }
    for s in &socks {
        if !s.node.is_empty() && s.node != "nil" && !node_ids.contains(s.node.as_str()) {
            invalid_refs.push(format!("socks '{}' -> node '{}' not found", s.id, s.node));
        }
    }
    for a in &acls {
        if let Some(ref nid) = a.node {
            if !nid.is_empty() && nid != "nil" && !node_ids.contains(nid.as_str()) {
                invalid_refs.push(format!("acl '{}' -> node '{nid}' not found", a.id));
            }
        }
    }

    let report = UciImportReport {
        global_fields,
        nodes: nodes.len(),
        nodes_skipped,
        shunt_rules: shunt_rules.len(),
        acls: acls.len(),
        socks: socks.len(),
        subscriptions: subscriptions.len(),
        skipped_reasons,
        invalid_refs,
    };

    Ok((
        StoreSnapshot {
            config,
            nodes,
            shunt_rules,
            acls,
            socks,
            subscriptions,
        },
        report,
    ))
}

fn diff_ids<'a>(
    existing: impl IntoIterator<Item = &'a str>,
    incoming: impl IntoIterator<Item = &'a str>,
    mode: ImportMode,
) -> CollectionDiff {
    let old_set: HashSet<&str> = existing.into_iter().collect();
    let new_set: HashSet<&str> = incoming.into_iter().collect();
    let mut added = 0usize;
    let mut updated = 0usize;
    for id in &new_set {
        if old_set.contains(id) {
            updated += 1;
        } else {
            added += 1;
        }
    }
    let removed = match mode {
        ImportMode::Merge => 0,
        ImportMode::Replace => old_set.iter().filter(|id| !new_set.contains(*id)).count(),
    };
    CollectionDiff {
        added,
        updated,
        removed,
    }
}

/// Preview what a UCI import will add, update (same-ID overwrite), and remove under `mode`.
pub fn preview_uci_import(
    existing: &StoreSnapshot,
    incoming: &StoreSnapshot,
    mode: ImportMode,
) -> UciImportPreview {
    UciImportPreview {
        mode: mode.as_str(),
        nodes: diff_ids(
            existing.nodes.iter().map(|x| x.id.as_str()),
            incoming.nodes.iter().map(|x| x.id.as_str()),
            mode,
        ),
        shunt_rules: diff_ids(
            existing.shunt_rules.iter().map(|x| x.id.as_str()),
            incoming.shunt_rules.iter().map(|x| x.id.as_str()),
            mode,
        ),
        acls: diff_ids(
            existing.acls.iter().map(|x| x.id.as_str()),
            incoming.acls.iter().map(|x| x.id.as_str()),
            mode,
        ),
        socks: diff_ids(
            existing.socks.iter().map(|x| x.id.as_str()),
            incoming.socks.iter().map(|x| x.id.as_str()),
            mode,
        ),
        subscriptions: diff_ids(
            existing.subscriptions.iter().map(|x| x.id.as_str()),
            incoming.subscriptions.iter().map(|x| x.id.as_str()),
            mode,
        ),
    }
}

/// Sanitize a snapshot for `replace` mode so `config.node` never dangles on a missing node.
pub fn sanitize_replace_snapshot(mut incoming: StoreSnapshot) -> StoreSnapshot {
    if let Some(ref active_id) = incoming.config.node {
        if !incoming.nodes.iter().any(|n| n.id == *active_id) {
            incoming.config.node = None;
        }
    }
    incoming
}

/// Merge an imported snapshot into an existing snapshot without discarding existing nodes/rules.
/// Same-ID items in `incoming` overwrite the matching item in `base`; unmatched items in `base` are preserved.
pub fn merge_snapshots(mut base: StoreSnapshot, incoming: StoreSnapshot) -> StoreSnapshot {
    for n in incoming.nodes {
        if let Some(slot) = base.nodes.iter_mut().find(|x| x.id == n.id) {
            *slot = n;
        } else {
            base.nodes.push(n);
        }
    }
    for r in incoming.shunt_rules {
        if let Some(slot) = base.shunt_rules.iter_mut().find(|x| x.id == r.id) {
            *slot = r;
        } else {
            base.shunt_rules.push(r);
        }
    }
    for a in incoming.acls {
        if let Some(slot) = base.acls.iter_mut().find(|x| x.id == a.id) {
            *slot = a;
        } else {
            base.acls.push(a);
        }
    }
    for s in incoming.socks {
        if let Some(slot) = base.socks.iter_mut().find(|x| x.id == s.id) {
            *slot = s;
        } else {
            base.socks.push(s);
        }
    }
    for sub in incoming.subscriptions {
        if let Some(slot) = base.subscriptions.iter_mut().find(|x| x.id == sub.id) {
            *slot = sub;
        } else {
            base.subscriptions.push(sub);
        }
    }
    if base.config.node.is_none() {
        if let Some(ref candidate_node) = incoming.config.node {
            if base.nodes.iter().any(|n| n.id == *candidate_node) {
                base.config.node = Some(candidate_node.clone());
            }
        }
    }
    base
}

/// Merge `incoming` into `base` and validate that the combined node graph has no reference cycles.
pub fn merge_snapshots_validated(
    base: StoreSnapshot,
    incoming: StoreSnapshot,
) -> Result<StoreSnapshot, ModelError> {
    let merged = merge_snapshots(base, incoming);
    crate::validate_nodes_graph(&merged.nodes).map_err(ModelError::Invalid)?;
    Ok(merged)
}

fn uci_to_node(sec: &UciSection, shunt_rule_ids: &[String]) -> Option<Node> {
    let raw_type = opt(sec, "type")?;
    let raw_proto = opt(sec, "protocol").unwrap_or("");

    // Map legacy standalone types (Naiveproxy, Hysteria2, SS-Rust) cleanly to Tachyon so no node is dropped.
    let (core_type, protocol) = match raw_type.to_ascii_lowercase().as_str() {
        "tachyon" => (CoreType::Tachyon, parse_protocol(raw_proto)?),
        "sing-box" => (CoreType::SingBox, parse_protocol(raw_proto)?),
        "xray" => (CoreType::Xray, parse_protocol(raw_proto)?),
        "socks" => (CoreType::Socks, Protocol::Socks),
        "naiveproxy" => (CoreType::Tachyon, Protocol::Naive),
        "hysteria2" => (CoreType::Tachyon, Protocol::Hysteria2),
        "ss-rust" => (CoreType::Tachyon, Protocol::Shadowsocks),
        _ => return None,
    };

    let mut node = Node {
        id: sec.name.clone(),
        remarks: opt(sec, "remarks").unwrap_or(&sec.name).into(),
        group: opt(sec, "group").unwrap_or_default().into(),
        add_mode: opt(sec, "add_mode").and_then(|v| v.parse().ok()).unwrap_or(0),
        core_type,
        protocol,
        address: opt(sec, "address").unwrap_or_default().into(),
        port: opt(sec, "port").and_then(|v| v.parse().ok()).unwrap_or(443),
        uuid: opt(sec, "uuid").map(str::to_string),
        username: opt(sec, "username").map(str::to_string),
        password: opt(sec, "password")
            .or_else(|| opt(sec, "hysteria2_auth_password"))
            .map(str::to_string),
        method: opt(sec, "method").or_else(|| opt(sec, "ss_method")).map(str::to_string),
        security: opt(sec, "security").map(str::to_string),
        alter_id: opt(sec, "alter_id").and_then(|v| v.parse().ok()),
        global_padding: opt_bool(sec, "global_padding", false),
        authenticated_length: opt_bool(sec, "authenticated_length", false),
        flow: opt(sec, "flow").map(str::to_string),
        encryption: opt(sec, "encryption").map(str::to_string),
        uot: opt_bool(sec, "uot", false),
        user_agent: opt(sec, "user_agent").map(str::to_string),
        domain_strategy: opt(sec, "domain_strategy").map(str::to_string),
        iface: opt(sec, "iface").map(str::to_string),
        ..Default::default()
    };

    // TLS
    let implicit_tls = matches!(
        protocol,
        Protocol::Hysteria2 | Protocol::Tuic | Protocol::Naive | Protocol::Anytls | Protocol::Masque | Protocol::Shadowtls
    );
    if opt_bool(sec, "tls", false) || implicit_tls {
        let mut tls = TlsConfig {
            enabled: true,
            server_name: opt(sec, "tls_serverName").map(str::to_string),
            disable_sni: opt_bool(sec, "tls_disable_sni", false),
            insecure: opt_bool(sec, "tls_allowInsecure", false),
            alpn: opt(sec, "alpn")
                .filter(|v| *v != "default")
                .map(split_csv)
                .unwrap_or_default(),
            pin_sha256: opt(sec, "tls_pinSHA256").map(str::to_string),
            certificate_pem: if opt_bool(sec, "tls_certificate", false) {
                opt(sec, "tls_certificate_pem").map(|v| v.replace("\\n", "\n"))
            } else {
                None
            },
            cipher_suites: opt(sec, "cipherSuites")
                .map(|v| v.split(':').filter(|s| !s.is_empty()).map(str::to_string).collect())
                .unwrap_or_default(),
            utls: opt_bool(sec, "utls", false) || opt_bool(sec, "reality", false),
            fingerprint: opt(sec, "fingerprint").map(str::to_string),
            reality: None,
            ech: None,
        };
        if opt_bool(sec, "reality", false) {
            if let Some(pbk) = opt(sec, "reality_publicKey") {
                tls.reality = Some(RealityConfig {
                    public_key: pbk.into(),
                    short_id: opt(sec, "reality_shortId").map(str::to_string),
                    spider_x: opt(sec, "reality_spiderX").map(str::to_string),
                    support_x25519mlkem768: opt_bool(sec, "reality_pq", false),
                });
            }
        }
        if opt_bool(sec, "ech", false) {
            tls.ech = Some(EchConfig {
                config: opt(sec, "ech_config").map(|v| v.replace("\\n", "\n")),
                query_server_name: opt(sec, "ech_query_server_name").map(str::to_string),
            });
        }
        node.tls = Some(tls);
    }

    // Transport
    if let Some(tr) = opt(sec, "transport") {
        node.transport = match tr {
            "tcp" | "raw" => {
                if opt(sec, "tcp_guise") == Some("http") {
                    Some(TransportConfig::Tcp {
                        http_guise: true,
                        host: sec
                            .lists
                            .get("tcp_guise_http_host")
                            .cloned()
                            .or_else(|| opt(sec, "tcp_guise_http_host").map(|v| vec![v.into()]))
                            .unwrap_or_default(),
                        path: sec
                            .lists
                            .get("tcp_guise_http_path")
                            .cloned()
                            .or_else(|| opt(sec, "tcp_guise_http_path").map(|v| vec![v.into()]))
                            .unwrap_or_default(),
                    })
                } else {
                    None
                }
            }
            "http" => Some(TransportConfig::Http {
                host: sec
                    .lists
                    .get("http_host")
                    .cloned()
                    .or_else(|| opt(sec, "http_host").map(|v| vec![v.into()]))
                    .unwrap_or_default(),
                path: opt(sec, "http_path").map(str::to_string),
                idle_timeout: if opt_bool(sec, "http_h2_health_check", false) {
                    opt(sec, "http_h2_read_idle_timeout").map(str::to_string)
                } else {
                    None
                },
                ping_timeout: if opt_bool(sec, "http_h2_health_check", false) {
                    opt(sec, "http_h2_health_check_timeout").map(str::to_string)
                } else {
                    None
                },
            }),
            "ws" => Some(TransportConfig::Ws {
                host: opt(sec, "ws_host").map(str::to_string),
                path: opt(sec, "ws_path").map(str::to_string),
                max_early_data: None,
                early_data_header_name: None,
            }),
            "httpupgrade" => Some(TransportConfig::Httpupgrade {
                host: opt(sec, "httpupgrade_host").map(str::to_string),
                path: opt(sec, "httpupgrade_path").map(str::to_string),
            }),
            "grpc" => Some(TransportConfig::Grpc {
                service_name: opt(sec, "grpc_serviceName").unwrap_or_default().into(),
                idle_timeout: if opt_bool(sec, "grpc_health_check", false) {
                    opt(sec, "grpc_idle_timeout").map(str::to_string)
                } else {
                    None
                },
                ping_timeout: if opt_bool(sec, "grpc_health_check", false) {
                    opt(sec, "grpc_health_check_timeout").map(str::to_string)
                } else {
                    None
                },
                permit_without_stream: opt_bool(sec, "grpc_permit_without_stream", false),
            }),
            "quic" => Some(TransportConfig::Quic),
            "xhttp" => {
                let xmux = if opt_bool(sec, "xhttp_xmux", false) {
                    Some(XmuxConfig {
                        max_concurrency: opt(sec, "xhttp_xmux_max_concurrency").map(str::to_string),
                        max_connections: opt(sec, "xhttp_xmux_max_connections").map(str::to_string),
                        c_max_reuse_times: opt(sec, "xhttp_xmux_c_max_reuse_times").map(str::to_string),
                        h_max_request_times: opt(sec, "xhttp_xmux_h_max_request_times").map(str::to_string),
                        h_max_reusable_secs: opt(sec, "xhttp_xmux_h_max_reusable_secs").map(str::to_string),
                        h_keep_alive_period: opt(sec, "xhttp_xmux_h_keep_alive_period").and_then(|v| v.parse().ok()),
                    })
                } else {
                    None
                };
                Some(TransportConfig::Xhttp {
                    host: opt(sec, "xhttp_host").map(str::to_string),
                    path: opt(sec, "xhttp_path").map(str::to_string),
                    mode: opt(sec, "xhttp_mode").map(str::to_string),
                    padding_bytes: opt(sec, "xhttp_padding_bytes").map(str::to_string),
                    no_grpc_header: opt_bool(sec, "xhttp_no_grpc_header", false),
                    extra_json: opt(sec, "xhttp_extra").map(str::to_string),
                    xmux,
                })
            }
            _ => None,
        };
    }

    if opt_bool(sec, "mux", false) {
        node.mux = Some(MuxConfig {
            enabled: true,
            protocol: opt(sec, "mux_type").map(str::to_string),
            max_connections: opt(sec, "mux_concurrency").and_then(|v| v.parse().ok()).unwrap_or(4),
            padding: opt_bool(sec, "mux_padding", false),
            brutal: opt_bool(sec, "tcpbrutal", false),
            brutal_up_mbps: opt(sec, "tcpbrutal_up_mbps").and_then(|v| v.parse().ok()).unwrap_or(10),
            brutal_down_mbps: opt(sec, "tcpbrutal_down_mbps").and_then(|v| v.parse().ok()).unwrap_or(50),
        });
    }

    if opt_bool(sec, "shadowtls", false) {
        node.shadowtls = Some(ShadowTlsConfig {
            version: opt(sec, "shadowtls_version").and_then(|v| v.parse().ok()).unwrap_or(3),
            password: opt(sec, "shadowtls_password").map(str::to_string),
            server_name: opt(sec, "shadowtls_serverName").map(str::to_string),
            utls: opt_bool(sec, "shadowtls_utls", false),
            fingerprint: opt(sec, "shadowtls_fingerprint").map(str::to_string),
        });
    }

    if opt_bool(sec, "plugin_enabled", false) {
        if let Some(p) = opt(sec, "plugin") {
            node.plugin = Some(PluginConfig {
                name: p.into(),
                opts: opt(sec, "plugin_opts").map(str::to_string),
            });
        }
    }

    match protocol {
        Protocol::Hysteria2 => {
            node.hysteria2 = Some(Hysteria2Config {
                hop_ports: opt(sec, "hysteria2_hop").map(str::to_string),
                hop_interval: opt(sec, "hysteria2_hop_interval").map(str::to_string),
                up_mbps: opt(sec, "hysteria2_up_mbps").and_then(|v| v.parse().ok()),
                down_mbps: opt(sec, "hysteria2_down_mbps").and_then(|v| v.parse().ok()),
                obfs_type: opt(sec, "hysteria2_obfs_type").map(str::to_string),
                obfs_password: opt(sec, "hysteria2_obfs_password").map(str::to_string),
                gecko_min_packet_size: opt(sec, "hysteria2_obfs_MinPacketSize").and_then(|v| v.parse().ok()),
                gecko_max_packet_size: opt(sec, "hysteria2_obfs_MaxPacketSize").and_then(|v| v.parse().ok()),
                idle_timeout: opt(sec, "hysteria2_idle_timeout").and_then(|v| v.parse().ok()),
                keep_alive_period: opt(sec, "hysteria2_keep_alive_period").and_then(|v| v.parse().ok()),
                stream_recv_win_mb: opt(sec, "hysteria2_stream_recv_win").and_then(|v| v.parse().ok()),
                conn_recv_win_mb: opt(sec, "hysteria2_conn_recv_win").and_then(|v| v.parse().ok()),
                disable_mtu_discovery: opt_bool(sec, "hysteria2_disable_mtu_discovery", false),
            });
        }
        Protocol::Tuic => {
            node.tuic = Some(TuicConfig {
                congestion_control: opt(sec, "tuic_congestion_control").map(str::to_string),
                udp_relay_mode: opt(sec, "tuic_udp_relay_mode").map(str::to_string),
                zero_rtt_handshake: opt_bool(sec, "tuic_zero_rtt_handshake", false),
                heartbeat_secs: opt(sec, "tuic_heartbeat").and_then(|v| v.parse().ok()),
                alpn: opt(sec, "tuic_alpn")
                    .filter(|v| *v != "default")
                    .map(split_csv)
                    .unwrap_or_else(|| vec!["h3".into()]),
            });
        }
        Protocol::Naive => {
            node.naive = Some(NaiveConfig {
                insecure_concurrency: opt(sec, "naive_insecure_concurrency").and_then(|v| v.parse().ok()).unwrap_or(0),
                quic: opt_bool(sec, "naive_quic", false) || raw_proto == "quic",
                congestion_control: opt(sec, "naive_congestion_control").map(str::to_string),
            });
        }
        Protocol::Wireguard | Protocol::Amneziawg => {
            let amnezia = if protocol == Protocol::Amneziawg || opt(sec, "awg_jc").is_some() {
                Some(AmneziaWgConfig {
                    jc: opt(sec, "awg_jc").and_then(|v| v.parse().ok()),
                    jmin: opt(sec, "awg_jmin").and_then(|v| v.parse().ok()),
                    jmax: opt(sec, "awg_jmax").and_then(|v| v.parse().ok()),
                    s1: opt(sec, "awg_s1").and_then(|v| v.parse().ok()),
                    s2: opt(sec, "awg_s2").and_then(|v| v.parse().ok()),
                    s3: opt(sec, "awg_s3").and_then(|v| v.parse().ok()),
                    s4: opt(sec, "awg_s4").and_then(|v| v.parse().ok()),
                    h1: opt(sec, "awg_h1").map(str::to_string),
                    h2: opt(sec, "awg_h2").map(str::to_string),
                    h3: opt(sec, "awg_h3").map(str::to_string),
                    h4: opt(sec, "awg_h4").map(str::to_string),
                    i1: opt(sec, "awg_i1").map(str::to_string),
                    i2: opt(sec, "awg_i2").map(str::to_string),
                    i3: opt(sec, "awg_i3").map(str::to_string),
                    i4: opt(sec, "awg_i4").map(str::to_string),
                    i5: opt(sec, "awg_i5").map(str::to_string),
                    header_protection_key: opt(sec, "awg_header_protection_key").map(str::to_string),
                })
            } else {
                None
            };
            node.wireguard = Some(WireguardConfig {
                local_address: sec
                    .lists
                    .get("wireguard_local_address")
                    .cloned()
                    .or_else(|| opt(sec, "wireguard_local_address").map(split_csv))
                    .unwrap_or_default(),
                private_key: opt(sec, "wireguard_secret_key").unwrap_or_default().into(),
                peer_public_key: opt(sec, "wireguard_public_key").unwrap_or_default().into(),
                pre_shared_key: opt(sec, "wireguard_preSharedKey").map(str::to_string),
                reserved: opt(sec, "wireguard_reserved").map(str::to_string),
                mtu: opt(sec, "wireguard_mtu").and_then(|v| v.parse().ok()),
                keep_alive: opt(sec, "wireguard_keepAlive").and_then(|v| v.parse().ok()),
                amnezia,
            });
        }
        Protocol::Masque => {
            let mut headers = BTreeMap::new();
            if let Some(raw_h) = opt(sec, "masque_headers") {
                for line in raw_h.replace("\\n", "\n").lines() {
                    if let Some((k, v)) = line.split_once(':') {
                        headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
                    }
                }
            }
            node.masque = Some(MasqueConfig {
                profile: opt(sec, "masque_profile").map(str::to_string),
                vhttp: opt(sec, "masque_vhttp").map(str::to_string),
                uri: opt(sec, "masque_uri").map(str::to_string),
                private_key: opt(sec, "masque_private_key")
                    .or_else(|| opt(sec, "masque_warp_private_key"))
                    .map(str::to_string),
                public_key: opt(sec, "masque_public_key")
                    .or_else(|| opt(sec, "masque_warp_public_key"))
                    .map(str::to_string),
                ip: opt(sec, "masque_ip").map(str::to_string),
                ipv6: opt(sec, "masque_ipv6").map(str::to_string),
                mtu: opt(sec, "masque_mtu").and_then(|v| v.parse().ok()),
                path: opt(sec, "masque_path").map(str::to_string),
                headers,
            });
        }
        Protocol::Shunt => {
            let mut rules = BTreeMap::new();
            for rid in shunt_rule_ids {
                if let Some(target) = opt(sec, rid) {
                    let proxy_tag = opt(sec, &format!("{rid}_proxy_tag")).map(str::to_string);
                    let fakedns = opt_bool(sec, &format!("{rid}_fakedns"), false);
                    rules.insert(
                        rid.clone(),
                        ShuntRuleTarget {
                            target: target.into(),
                            proxy_tag,
                            fakedns,
                        },
                    );
                }
            }
            node.shunt = Some(ShuntConfig {
                default_node: opt(sec, "default_node").unwrap_or("_direct").into(),
                fakedns: opt_bool(sec, "fakedns", false),
                default_fakedns: opt_bool(sec, "default_fakedns", false),
                shunt_group: opt(sec, "shunt_group").map(str::to_string),
                domain_strategy: opt(sec, "domainStrategy").map(str::to_string),
                rules,
            });
        }
        Protocol::UrlTest | Protocol::Balancing => {
            let list_key = if protocol == Protocol::UrlTest {
                "urltest_node"
            } else {
                "balancing_node"
            };
            node.urltest = Some(UrlTestConfig {
                nodes: sec.lists.get(list_key).cloned().unwrap_or_default(),
                url: opt(sec, "urltest_url").map(str::to_string),
                interval: opt(sec, "urltest_interval").map(str::to_string),
                tolerance: opt(sec, "urltest_tolerance").and_then(|v| v.parse().ok()),
                idle_timeout: opt(sec, "urltest_idle_timeout").map(str::to_string),
                interrupt_exist_connections: opt_bool(sec, "urltest_interrupt_exist_connections", false),
            });
        }
        _ => {}
    }

    // Chain proxy
    node.chain_proxy = match opt(sec, "chain_proxy") {
        Some("1") => opt(sec, "preproxy_node").map(|id| ChainProxy::Preproxy { node_id: id.into() }),
        Some("2") => opt(sec, "to_node").map(|id| ChainProxy::Landing { node_id: id.into() }),
        Some("3") => opt(sec, "outbound_iface").map(|i| ChainProxy::OutboundIface { iface: i.into() }),
        _ => None,
    };

    if let Some(proto) = opt(sec, "domain_resolver") {
        let server = if proto == "https" {
            opt(sec, "domain_resolver_dns_https")
        } else {
            opt(sec, "domain_resolver_dns")
        };
        if let Some(srv) = server {
            node.domain_resolver = Some(NodeDnsResolver {
                proto: proto.into(),
                server: srv.into(),
            });
        }
    }

    // Validate protocol-required fields so incomplete placeholder node sections are rejected
    if !node_has_required_fields(&node) {
        return None;
    }

    Some(node)
}

fn node_has_required_fields(node: &Node) -> bool {
    match node.protocol {
        Protocol::Shunt => node.shunt.is_some(),
        Protocol::UrlTest | Protocol::Balancing => node
            .urltest
            .as_ref()
            .is_some_and(|u| !u.nodes.is_empty()),
        Protocol::Iface => node.iface.as_deref().is_some_and(|s| !s.trim().is_empty()),
        Protocol::Vless | Protocol::Vmess => {
            !node.address.trim().is_empty()
                && node.port > 0
                && node.uuid.as_deref().is_some_and(|s| !s.trim().is_empty())
        }
        Protocol::Trojan | Protocol::Hysteria2 | Protocol::Anytls => {
            !node.address.trim().is_empty()
                && node.port > 0
                && node.password.as_deref().is_some_and(|s| !s.trim().is_empty())
        }
        Protocol::Shadowsocks => {
            !node.address.trim().is_empty()
                && node.port > 0
                && node.password.as_deref().is_some_and(|s| !s.trim().is_empty())
                && node.method.as_deref().is_some_and(|s| !s.trim().is_empty())
        }
        Protocol::Wireguard | Protocol::Amneziawg => {
            !node.address.trim().is_empty()
                && node.port > 0
                && node
                    .wireguard
                    .as_ref()
                    .is_some_and(|w| !w.private_key.trim().is_empty())
        }
        _ => !node.address.trim().is_empty() && node.port > 0,
    }
}

fn parse_protocol(raw: &str) -> Option<Protocol> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "vless" => Some(Protocol::Vless),
        "vmess" => Some(Protocol::Vmess),
        "trojan" => Some(Protocol::Trojan),
        "shadowsocks" | "ss" => Some(Protocol::Shadowsocks),
        "hysteria2" | "hy2" => Some(Protocol::Hysteria2),
        "tuic" => Some(Protocol::Tuic),
        "anytls" => Some(Protocol::Anytls),
        "naive" | "https" => Some(Protocol::Naive),
        "wireguard" => Some(Protocol::Wireguard),
        "amneziawg" => Some(Protocol::Amneziawg),
        "masque" => Some(Protocol::Masque),
        "socks" => Some(Protocol::Socks),
        "http" => Some(Protocol::Http),
        "shadowtls" => Some(Protocol::Shadowtls),
        "_shunt" => Some(Protocol::Shunt),
        "_urltest" => Some(Protocol::UrlTest),
        "_balancing" => Some(Protocol::Balancing),
        "_iface" => Some(Protocol::Iface),
        _ => None,
    }
}
