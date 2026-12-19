use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct GlobalConfig {
    pub enabled: bool,
    pub node: Option<String>,
    pub node_socks_port: u16,
    pub node_socks_bind_local: bool,
    pub socks_enabled: bool,
    pub acl_enable: bool,
    pub dns: DnsConfig,
    pub proxy: ProxyModeConfig,
    pub forwarding: ForwardingConfig,
    pub apps: AppConfig,
    pub rules: RulesConfig,
    pub subscribe: SubscribeGlobalConfig,
    pub tls_fragment: TlsFragmentConfig,
    pub logging: LogConfig,
    pub runtime: RuntimeConfig,
}

impl GlobalConfig {
    pub fn with_defaults() -> Self {
        Self {
            enabled: false,
            node: None,
            node_socks_port: 1070,
            node_socks_bind_local: true,
            socks_enabled: false,
            acl_enable: false,
            dns: DnsConfig::default(),
            proxy: ProxyModeConfig::default(),
            forwarding: ForwardingConfig::default(),
            apps: AppConfig::default(),
            rules: RulesConfig::default(),
            subscribe: SubscribeGlobalConfig::default(),
            tls_fragment: TlsFragmentConfig::default(),
            logging: LogConfig::default(),
            runtime: RuntimeConfig::default(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum DnsShunt {
    #[default]
    ChinadnsNg,
    Dnsmasq,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum DnsMode {
    #[default]
    Tachyon,
    SingBox,
    Xray,
    Tcp,
    Udp,
    Dns2socks,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum RemoteDnsProtocol {
    #[default]
    Tcp,
    Udp,
    Doh,
    Http3,
    Tls,
    Quic,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct DnsConfig {
    pub shunt: DnsShunt,
    pub mode: DnsMode,
    pub remote_protocol: RemoteDnsProtocol,
    pub direct_mode: String,
    pub direct_dns: String,
    pub remote_dns: String,
    pub remote_dns_doh: String,
    pub remote_dns_client_ip: Option<String>,
    pub remote_fakedns: bool,
    pub remote_rewrite_ttl: u32,
    pub filter_proxy_ipv6: bool,
    pub dns_redirect: bool,
    pub chinadns_default_tag: String,
    pub use_default_dns: String,
    pub force_https_soa: bool,
    pub cache: bool,
}

impl Default for DnsConfig {
    fn default() -> Self {
        Self {
            shunt: DnsShunt::ChinadnsNg,
            mode: DnsMode::Tachyon,
            remote_protocol: RemoteDnsProtocol::Doh,
            direct_mode: String::new(),
            direct_dns: "223.5.5.5".into(),
            remote_dns: "1.1.1.1".into(),
            remote_dns_doh: "https://1.1.1.1/dns-query".into(),
            remote_dns_client_ip: None,
            remote_fakedns: false,
            remote_rewrite_ttl: 30,
            filter_proxy_ipv6: true,
            dns_redirect: true,
            chinadns_default_tag: "none".into(),
            use_default_dns: "direct".into(),
            force_https_soa: false,
            cache: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ProxyModeConfig {
    pub preset: String,
    pub use_direct_list: bool,
    pub use_proxy_list: bool,
    pub use_block_list: bool,
    pub use_gfw_list: bool,
    pub chn_list: String,
    pub tcp_proxy_mode: String,
    pub udp_proxy_mode: String,
    pub localhost_proxy: bool,
    pub client_proxy: bool,
}

impl Default for ProxyModeConfig {
    fn default() -> Self {
        Self {
            preset: "chn_whitelist".into(),
            use_direct_list: true,
            use_proxy_list: true,
            use_block_list: true,
            use_gfw_list: true,
            chn_list: "direct".into(),
            tcp_proxy_mode: "proxy".into(),
            udp_proxy_mode: "proxy".into(),
            localhost_proxy: true,
            client_proxy: true,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum TcpProxyWay {
    #[default]
    Tproxy,
    Redirect,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ForwardingConfig {
    pub tcp_proxy_way: TcpProxyWay,
    pub ipv6_tproxy: bool,
    pub lan_ip_direct: bool,
    pub tcp_no_redir_ports: String,
    pub udp_no_redir_ports: String,
    pub tcp_proxy_drop_ports: String,
    pub udp_proxy_drop_ports: String,
    pub tcp_redir_ports: String,
    pub udp_redir_ports: String,
    pub redir_port: u16,
    pub dns_listen_port: u16,
    pub chinadns_port: u16,
    pub dnsmasq_port: u16,
    pub route_table: u32,
}

impl ForwardingConfig {
    /// Validate and return the policy routing table ID.
    /// Linux reserves 0 (unspec), 253 (default), 254 (main), 255 (local).
    pub fn validated_route_table(&self) -> Result<u32, String> {
        let t = if self.route_table == 0 { 101 } else { self.route_table };
        if matches!(t, 253 | 254 | 255) {
            return Err(format!(
                "Invalid forwarding.route_table={t}: Linux reserves tables 253, 254, and 255"
            ));
        }
        Ok(t)
    }
}

impl Default for ForwardingConfig {
    fn default() -> Self {
        Self {
            tcp_proxy_way: TcpProxyWay::Tproxy,
            ipv6_tproxy: false,
            lan_ip_direct: true,
            tcp_no_redir_ports: "disable".into(),
            udp_no_redir_ports: "disable".into(),
            tcp_proxy_drop_ports: "disable".into(),
            udp_proxy_drop_ports: "443".into(),
            tcp_redir_ports: "22,25,53,80,143,443,465,587,853,873,993,995,5222,8080,8443,9418".into(),
            udp_redir_ports: "1:65535".into(),
            redir_port: 1042,
            dns_listen_port: 15363,
            chinadns_port: 15365,
            dnsmasq_port: 11410,
            route_table: 101,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum TachyonVariant {
    #[default]
    Light,
    Standard,
    Perf,
}

impl TachyonVariant {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Light => "light",
            Self::Standard => "standard",
            Self::Perf => "perf",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AppConfig {
    pub tachyon_file: String,
    pub tachyon_variant: TachyonVariant,
    pub tachyon_prerelease: bool,
    pub sing_box_file: String,
    pub xray_file: String,
    pub geoview_file: String,
    pub chinadns_ng_file: String,
    pub gh_proxy_url: String,
    /// When true and the local proxy service is running, component/rule updates route via local SOCKS5 proxy.
    pub use_proxy_for_updates: bool,
    /// Security opt-in: allow installing component updates even when upstream release metadata omits a SHA256 digest.
    pub allow_unverified_component_update: bool,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            tachyon_file: "/usr/bin/tachyon-core".into(),
            tachyon_variant: TachyonVariant::Light,
            tachyon_prerelease: false,
            sing_box_file: "/usr/bin/sing-box".into(),
            xray_file: "/usr/bin/xray".into(),
            geoview_file: "/usr/bin/geoview".into(),
            chinadns_ng_file: "/usr/bin/chinadns-ng".into(),
            gh_proxy_url: String::new(),
            use_proxy_for_updates: true,
            allow_unverified_component_update: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct RulesConfig {
    pub v2ray_location_asset: String,
    pub rules_dir: String,
    pub gfwlist_url: Vec<String>,
    pub chnroute_url: Vec<String>,
    pub chnroute6_url: Vec<String>,
    pub chnlist_url: Vec<String>,
    pub geoip_url: String,
    pub geosite_url: String,
}

impl Default for RulesConfig {
    fn default() -> Self {
        Self {
            v2ray_location_asset: "/usr/share/v2ray".into(),
            rules_dir: "/etc/passwall-rust/rules".into(),
            gfwlist_url: vec!["https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/gfw.txt".into()],
            chnroute_url: vec![
                "https://ispip.clang.cn/all_cn.txt".into(),
                "https://raw.githubusercontent.com/gaoyifan/china-operator-ip/ip-lists/china.txt".into(),
            ],
            chnroute6_url: vec![
                "https://ispip.clang.cn/all_cn_ipv6.txt".into(),
                "https://raw.githubusercontent.com/gaoyifan/china-operator-ip/ip-lists/china6.txt".into(),
            ],
            chnlist_url: vec![
                "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/china-list.txt".into(),
            ],
            geoip_url: "https://github.com/Loyalsoldier/geoip/releases/latest/download/geoip.dat".into(),
            geosite_url: "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geosite.dat".into(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct SubscribeGlobalConfig {
    pub filter_keyword_mode: u8,
    pub filter_discard_list: Vec<String>,
    pub filter_keep_list: Vec<String>,
    pub ss_type: Option<String>,
    pub trojan_type: Option<String>,
    pub vmess_type: Option<String>,
    pub vless_type: Option<String>,
    pub hysteria2_type: Option<String>,
    pub other_type: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct TlsFragmentConfig {
    pub tachyon_fragment: bool,
    pub tachyon_record_fragment: bool,
    pub singbox_fragment: bool,
    pub singbox_record_fragment: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct LogConfig {
    pub log_node: bool,
    pub loglevel: String,
    pub log_chinadns_ng: bool,
    pub log_file: String,
}

impl Default for LogConfig {
    fn default() -> Self {
        Self {
            log_node: false,
            loglevel: "warn".into(),
            log_chinadns_ng: false,
            log_file: "/tmp/log/passwall-rs.log".into(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct RuntimeConfig {
    pub run_dir: String,
    pub cache_dir: String,
    pub socket_path: String,
    pub url_test_url: String,
}

impl Default for RuntimeConfig {
    fn default() -> Self {
        Self {
            run_dir: "/tmp/etc/passwall-rs".into(),
            cache_dir: "/tmp/etc/passwall-rs_tmp".into(),
            socket_path: "/var/run/passwall-rs.sock".into(),
            url_test_url: "https://www.gstatic.com/generate_204".into(),
        }
    }
}
