use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CoreType {
    Tachyon,
    SingBox,
    Xray,
    Socks,
}

impl CoreType {
    pub fn display_name(&self) -> &'static str {
        match self {
            Self::Tachyon => "Tachyon",
            Self::SingBox => "Sing-Box",
            Self::Xray => "Xray",
            Self::Socks => "Socks",
        }
    }

    pub fn parse_loose(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "tachyon" | "tachyon-core" => Some(Self::Tachyon),
            "sing-box" | "singbox" => Some(Self::SingBox),
            "xray" | "v2ray" => Some(Self::Xray),
            "socks" => Some(Self::Socks),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Protocol {
    Vless,
    Vmess,
    Trojan,
    Shadowsocks,
    Hysteria2,
    Tuic,
    Anytls,
    Naive,
    Wireguard,
    Amneziawg,
    Masque,
    Socks,
    Http,
    Shadowtls,
    #[serde(rename = "_shunt")]
    Shunt,
    #[serde(rename = "_urltest")]
    UrlTest,
    #[serde(rename = "_balancing")]
    Balancing,
    #[serde(rename = "_iface")]
    Iface,
}

impl Protocol {
    pub fn is_special(&self) -> bool {
        matches!(self, Self::Shunt | Self::UrlTest | Self::Balancing | Self::Iface)
    }

    pub fn short_label(&self) -> &'static str {
        match self {
            Self::Vless => "VLESS",
            Self::Vmess => "VMess",
            Self::Trojan => "Trojan",
            Self::Shadowsocks => "SS",
            Self::Hysteria2 => "HY2",
            Self::Tuic => "TUIC",
            Self::Anytls => "AnyTLS",
            Self::Naive => "Naive",
            Self::Wireguard => "WG",
            Self::Amneziawg => "AWG",
            Self::Masque => "MASQUE",
            Self::Socks => "Socks",
            Self::Http => "HTTP",
            Self::Shadowtls => "ShadowTLS",
            Self::Shunt => "Shunt",
            Self::UrlTest => "URLTest",
            Self::Balancing => "Balancing",
            Self::Iface => "Interface",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Node {
    pub id: String,
    pub remarks: String,
    pub group: String,
    /// Stable subscription identifier when `add_mode == 2`.
    pub sub_id: Option<String>,
    /// 0 = manual, 1 = imported link, 2 = subscription
    pub add_mode: u8,
    pub core_type: CoreType,
    pub protocol: Protocol,
    pub address: String,
    pub port: u16,

    // Auth & common protocol parameters
    pub uuid: Option<String>,
    pub username: Option<String>,
    pub password: Option<String>,
    pub method: Option<String>,
    pub security: Option<String>,
    pub alter_id: Option<u16>,
    pub global_padding: bool,
    pub authenticated_length: bool,
    pub flow: Option<String>,
    pub encryption: Option<String>,
    pub uot: bool,
    pub user_agent: Option<String>,

    // Shared feature blocks
    pub tls: Option<TlsConfig>,
    pub transport: Option<TransportConfig>,
    pub mux: Option<MuxConfig>,
    pub shadowtls: Option<ShadowTlsConfig>,
    pub plugin: Option<PluginConfig>,

    // Protocol-specific blocks
    pub hysteria2: Option<Hysteria2Config>,
    pub tuic: Option<TuicConfig>,
    pub naive: Option<NaiveConfig>,
    pub wireguard: Option<WireguardConfig>,
    pub masque: Option<MasqueConfig>,
    pub shunt: Option<ShuntConfig>,
    pub urltest: Option<UrlTestConfig>,
    pub iface: Option<String>,

    // Routing / chaining / per-node DNS
    pub chain_proxy: Option<ChainProxy>,
    pub domain_resolver: Option<NodeDnsResolver>,
    pub domain_strategy: Option<String>,
}

impl Default for Node {
    fn default() -> Self {
        Self {
            id: String::new(),
            remarks: String::new(),
            group: String::new(),
            sub_id: None,
            add_mode: 0,
            core_type: CoreType::Tachyon,
            protocol: Protocol::Vless,
            address: String::new(),
            port: 443,
            uuid: None,
            username: None,
            password: None,
            method: None,
            security: None,
            alter_id: None,
            global_padding: false,
            authenticated_length: false,
            flow: None,
            encryption: None,
            uot: false,
            user_agent: None,
            tls: None,
            transport: None,
            mux: None,
            shadowtls: None,
            plugin: None,
            hysteria2: None,
            tuic: None,
            naive: None,
            wireguard: None,
            masque: None,
            shunt: None,
            urltest: None,
            iface: None,
            chain_proxy: None,
            domain_resolver: None,
            domain_strategy: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct TlsConfig {
    pub enabled: bool,
    pub server_name: Option<String>,
    pub disable_sni: bool,
    pub insecure: bool,
    pub alpn: Vec<String>,
    pub pin_sha256: Option<String>,
    pub certificate_pem: Option<String>,
    pub cipher_suites: Vec<String>,
    pub utls: bool,
    pub fingerprint: Option<String>,
    pub reality: Option<RealityConfig>,
    pub ech: Option<EchConfig>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct RealityConfig {
    pub public_key: String,
    pub short_id: Option<String>,
    pub spider_x: Option<String>,
    pub support_x25519mlkem768: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct EchConfig {
    pub config: Option<String>,
    pub query_server_name: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum TransportConfig {
    Tcp {
        #[serde(default)]
        http_guise: bool,
        #[serde(default)]
        host: Vec<String>,
        #[serde(default)]
        path: Vec<String>,
    },
    Http {
        #[serde(default)]
        host: Vec<String>,
        path: Option<String>,
        idle_timeout: Option<String>,
        ping_timeout: Option<String>,
    },
    Ws {
        host: Option<String>,
        path: Option<String>,
        max_early_data: Option<u32>,
        early_data_header_name: Option<String>,
    },
    Httpupgrade {
        host: Option<String>,
        path: Option<String>,
    },
    Grpc {
        service_name: String,
        idle_timeout: Option<String>,
        ping_timeout: Option<String>,
        #[serde(default)]
        permit_without_stream: bool,
    },
    Quic,
    Xhttp {
        host: Option<String>,
        path: Option<String>,
        mode: Option<String>,
        padding_bytes: Option<String>,
        #[serde(default)]
        no_grpc_header: bool,
        extra_json: Option<String>,
        xmux: Option<XmuxConfig>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct XmuxConfig {
    pub max_concurrency: Option<String>,
    pub max_connections: Option<String>,
    pub c_max_reuse_times: Option<String>,
    pub h_max_request_times: Option<String>,
    pub h_max_reusable_secs: Option<String>,
    pub h_keep_alive_period: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct MuxConfig {
    pub enabled: bool,
    pub protocol: Option<String>,
    pub max_connections: u16,
    pub padding: bool,
    pub brutal: bool,
    pub brutal_up_mbps: u32,
    pub brutal_down_mbps: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct ShadowTlsConfig {
    pub version: u8,
    pub password: Option<String>,
    pub server_name: Option<String>,
    pub utls: bool,
    pub fingerprint: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct PluginConfig {
    pub name: String,
    pub opts: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct Hysteria2Config {
    pub hop_ports: Option<String>,
    pub hop_interval: Option<String>,
    pub up_mbps: Option<u32>,
    pub down_mbps: Option<u32>,
    pub obfs_type: Option<String>,
    pub obfs_password: Option<String>,
    pub gecko_min_packet_size: Option<u16>,
    pub gecko_max_packet_size: Option<u16>,
    pub idle_timeout: Option<u16>,
    pub keep_alive_period: Option<u16>,
    pub stream_recv_win_mb: Option<u32>,
    pub conn_recv_win_mb: Option<u32>,
    pub disable_mtu_discovery: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct TuicConfig {
    pub congestion_control: Option<String>,
    pub udp_relay_mode: Option<String>,
    pub zero_rtt_handshake: bool,
    pub heartbeat_secs: Option<u16>,
    pub alpn: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct NaiveConfig {
    pub insecure_concurrency: u16,
    pub quic: bool,
    pub congestion_control: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct WireguardConfig {
    pub local_address: Vec<String>,
    pub private_key: String,
    pub peer_public_key: String,
    pub pre_shared_key: Option<String>,
    pub reserved: Option<String>,
    pub mtu: Option<u32>,
    pub keep_alive: Option<u32>,
    pub amnezia: Option<AmneziaWgConfig>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct AmneziaWgConfig {
    pub jc: Option<u32>,
    pub jmin: Option<u32>,
    pub jmax: Option<u32>,
    pub s1: Option<u32>,
    pub s2: Option<u32>,
    pub s3: Option<u32>,
    pub s4: Option<u32>,
    pub h1: Option<String>,
    pub h2: Option<String>,
    pub h3: Option<String>,
    pub h4: Option<String>,
    pub i1: Option<String>,
    pub i2: Option<String>,
    pub i3: Option<String>,
    pub i4: Option<String>,
    pub i5: Option<String>,
    pub header_protection_key: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct MasqueConfig {
    pub profile: Option<String>,
    pub vhttp: Option<String>,
    pub uri: Option<String>,
    pub private_key: Option<String>,
    pub public_key: Option<String>,
    pub ip: Option<String>,
    pub ipv6: Option<String>,
    pub mtu: Option<u32>,
    pub path: Option<String>,
    pub headers: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct ShuntConfig {
    pub default_node: String,
    pub fakedns: bool,
    pub default_fakedns: bool,
    pub shunt_group: Option<String>,
    pub domain_strategy: Option<String>,
    /// Maps shunt_rule_id -> target ("_direct", "_blackhole", "_default", or node_id)
    pub rules: BTreeMap<String, ShuntRuleTarget>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct ShuntRuleTarget {
    pub target: String,
    pub proxy_tag: Option<String>,
    pub fakedns: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct UrlTestConfig {
    pub nodes: Vec<String>,
    pub url: Option<String>,
    pub interval: Option<String>,
    pub tolerance: Option<u16>,
    pub idle_timeout: Option<String>,
    pub interrupt_exist_connections: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum ChainProxy {
    Preproxy { node_id: String },
    Landing { node_id: String },
    OutboundIface { iface: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeDnsResolver {
    pub proto: String,
    pub server: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct ShuntRule {
    pub id: String,
    pub remarks: String,
    pub group: Option<String>,
    pub network: Option<String>,
    pub protocol: Vec<String>,
    pub inbound: Vec<String>,
    pub source: Vec<String>,
    pub port: Option<String>,
    pub domain_list: Vec<String>,
    pub ip_list: Vec<String>,
    pub invert: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct AclRule {
    pub id: String,
    pub enabled: bool,
    pub remarks: String,
    pub interface: Option<String>,
    pub sources: Vec<String>,
    pub mode: String,
    pub use_global_config: bool,
    pub node: Option<String>,
    pub dns_shunt: Option<String>,
    pub dns_mode: Option<String>,
    pub remote_dns_protocol: Option<String>,
    pub remote_dns: Option<String>,
    pub remote_dns_doh: Option<String>,
    pub remote_fakedns: bool,
    pub remote_rewrite_ttl: Option<u32>,
    pub filter_proxy_ipv6: bool,
    pub tcp_no_redir_ports: Option<String>,
    pub udp_no_redir_ports: Option<String>,
    pub tcp_proxy_drop_ports: Option<String>,
    pub udp_proxy_drop_ports: Option<String>,
    pub tcp_redir_ports: Option<String>,
    pub udp_redir_ports: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct SocksService {
    pub id: String,
    pub enabled: bool,
    pub node: String,
    pub bind_local: bool,
    pub port: u16,
    pub http_port: u16,
    pub log: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct Subscription {
    pub id: String,
    pub remark: String,
    pub url: String,
    pub allow_insecure: Option<bool>,
    pub user_agent: Option<String>,
    pub access_mode: Option<String>,
    pub filter_keyword_mode: Option<u8>,
    pub filter_discard_list: Vec<String>,
    pub filter_keep_list: Vec<String>,
    pub ss_type: Option<String>,
    pub trojan_type: Option<String>,
    pub vmess_type: Option<String>,
    pub vless_type: Option<String>,
    pub hysteria2_type: Option<String>,
    pub other_type: Option<String>,
    pub rem_traffic: Option<String>,
    pub expired_date: Option<String>,
    pub md5: Option<String>,
}

/// Detect reference cycles across `URLTest`/`Balancing` members, `Shunt` targets, and
/// `ChainProxy` (`Preproxy`/`Landing`) links using an explicit heap stack + three-color DFS
/// (O(1) call-stack depth — immune to stack overflow on arbitrarily deep acyclic chains).
/// Shared non-cyclic DAG children are allowed.
pub fn validate_nodes_graph(nodes: &[Node]) -> Result<(), String> {
    use std::collections::HashMap;

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Color {
        Unvisited,
        Visiting,
        Visited,
    }

    let by_id: HashMap<&str, &Node> = nodes.iter().map(|n| (n.id.as_str(), n)).collect();
    let mut color: HashMap<&str, Color> =
        nodes.iter().map(|n| (n.id.as_str(), Color::Unvisited)).collect();

    fn collect_edges(node: &Node) -> Vec<&str> {
        let mut edges = Vec::new();
        if let Some(ref ut) = node.urltest {
            for mid in &ut.nodes {
                if !mid.is_empty() {
                    edges.push(mid.as_str());
                }
            }
        }
        if let Some(ref sh) = node.shunt {
            if !sh.default_node.is_empty() && !sh.default_node.starts_with('_') {
                edges.push(sh.default_node.as_str());
            }
            for rt in sh.rules.values() {
                if !rt.target.is_empty() && !rt.target.starts_with('_') {
                    edges.push(rt.target.as_str());
                }
                if let Some(ref pt) = rt.proxy_tag {
                    if !pt.is_empty() && !pt.starts_with('_') {
                        edges.push(pt.as_str());
                    }
                }
            }
        }
        match &node.chain_proxy {
            Some(ChainProxy::Preproxy { node_id }) | Some(ChainProxy::Landing { node_id }) => {
                if !node_id.is_empty() {
                    edges.push(node_id.as_str());
                }
            }
            _ => {}
        }
        edges
    }

    // Frame: (node_id, outgoing_edges, next_edge_index)
    let mut stack: Vec<(&str, Vec<&str>, usize)> = Vec::new();
    let mut path: Vec<&str> = Vec::new();

    for start in nodes {
        let start_id = start.id.as_str();
        if color.get(start_id).copied() != Some(Color::Unvisited) {
            continue;
        }
        color.insert(start_id, Color::Visiting);
        path.push(start_id);
        stack.push((start_id, collect_edges(start), 0));

        while let Some((cur_id, edges, idx)) = stack.last_mut() {
            if *idx >= edges.len() {
                let done_id = *cur_id;
                stack.pop();
                path.pop();
                color.insert(done_id, Color::Visited);
                continue;
            }
            let next_id = edges[*idx];
            *idx += 1;

            match color.get(next_id).copied() {
                Some(Color::Visiting) => {
                    let pos = path.iter().position(|&x| x == next_id).unwrap_or(0);
                    let mut cycle: Vec<&str> = path[pos..].to_vec();
                    cycle.push(next_id);
                    return Err(format!(
                        "node reference cycle detected: {}",
                        cycle.join(" -> ")
                    ));
                }
                Some(Color::Visited) | None => {
                    // Either already verified acyclic or external/missing ID (checked separately)
                    continue;
                }
                Some(Color::Unvisited) => {
                    if let Some(next_node) = by_id.get(next_id) {
                        color.insert(next_id, Color::Visiting);
                        path.push(next_id);
                        stack.push((next_id, collect_edges(next_node), 0));
                    }
                }
            }
        }
    }
    Ok(())
}

/// Find every active reference to `target_id` across global config, nodes (shunt/urltest/chain),
/// ACLs, and Socks services so deleting a referenced node can be blocked cleanly.
pub fn find_node_references(snap: &crate::StoreSnapshot, target_id: &str) -> Vec<String> {
    let mut refs = Vec::new();
    if snap.config.node.as_deref() == Some(target_id) {
        refs.push("config.node (active global node)".into());
    }
    for n in &snap.nodes {
        if n.id == target_id {
            continue;
        }
        if let Some(ref ut) = n.urltest {
            if ut.nodes.iter().any(|m| m == target_id) {
                refs.push(format!("urltest node '{}' ({})", n.id, n.remarks));
            }
        }
        if let Some(ref sh) = n.shunt {
            if sh.default_node == target_id {
                refs.push(format!("shunt node '{}' default_node", n.id));
            }
            for (rid, rt) in &sh.rules {
                if rt.target == target_id {
                    refs.push(format!("shunt node '{}' rule '{rid}'", n.id));
                }
                if rt.proxy_tag.as_deref() == Some(target_id) {
                    refs.push(format!("shunt node '{}' rule '{rid}' proxy_tag", n.id));
                }
            }
        }
        match &n.chain_proxy {
            Some(ChainProxy::Preproxy { node_id }) if node_id == target_id => {
                refs.push(format!("node '{}' preproxy", n.id));
            }
            Some(ChainProxy::Landing { node_id }) if node_id == target_id => {
                refs.push(format!("node '{}' landing", n.id));
            }
            _ => {}
        }
    }
    for a in &snap.acls {
        if a.node.as_deref() == Some(target_id) {
            refs.push(format!("acl '{}' ({})", a.id, a.remarks));
        }
    }
    for s in &snap.socks {
        if s.node == target_id {
            refs.push(format!("socks '{}' (port {})", s.id, s.port));
        }
    }
    refs
}
