use crate::NetError;
use pw_model::{AclRule, GlobalConfig, TcpProxyWay, parse_strict_cidr};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::fs;
use std::net::{IpAddr, ToSocketAddrs};
use std::path::Path;
use std::process::Command;

pub const NFT_TABLE: &str = "passwall_rs";
pub const TPROXY_MARK: &str = "0x50005732";
pub const DIRECT_MARK_MASK: &str = "0x000000ff";
pub const DIRECT_MARK_VAL: &str = "0x000000ff";
pub const ROUTE_TABLE: &str = "101";
pub const DIRECT_GID: u32 = 9911;

#[derive(Debug, Clone)]
pub struct NftRenderInput {
    pub config: GlobalConfig,
    pub redir_port: u16,
    pub dns_redirect_port: u16,
    pub effective_tcp_way: TcpProxyWay,
    pub vps_ipv4: Vec<String>,
    pub vps_ipv6: Vec<String>,
    pub wan_ipv4: Vec<String>,
    pub wan_ipv6: Vec<String>,
    pub chnroute_ipv4: Vec<String>,
    pub chnroute_ipv6: Vec<String>,
    pub direct_ipv4: Vec<String>,
    pub direct_ipv6: Vec<String>,
    pub proxy_ipv4: Vec<String>,
    pub proxy_ipv6: Vec<String>,
    pub block_ipv4: Vec<String>,
    pub block_ipv6: Vec<String>,
    pub acls: Vec<AclRule>,
    pub use_fakedns: bool,
}

#[derive(Debug, Clone)]
enum AclSourceMatch {
    Ether(String),
    Ipv4(String),
    Ipv6(String),
}

impl AclSourceMatch {
    fn expr(&self) -> &str {
        match self {
            Self::Ether(s) | Self::Ipv4(s) | Self::Ipv6(s) => s,
        }
    }

    fn allows_v4(&self) -> bool {
        matches!(self, Self::Ether(_) | Self::Ipv4(_))
    }

    fn allows_v6(&self) -> bool {
        matches!(self, Self::Ether(_) | Self::Ipv6(_))
    }
}

fn acl_source_match_expr(src: &str) -> Option<AclSourceMatch> {
    let s = src.trim();
    if s.is_empty() {
        return None;
    }
    // MAC address: aa:bb:cc:dd:ee:ff
    let parts: Vec<&str> = s.split(':').collect();
    if parts.len() == 6 && parts.iter().all(|p| p.len() == 2 && p.chars().all(|c| c.is_ascii_hexdigit())) {
        return Some(AclSourceMatch::Ether(format!("ether saddr {}", s.to_ascii_lowercase())));
    }
    // IPv4 / IPv6 range: ip1-ip2
    if let Some((a, b)) = s.split_once('-') {
        if let (Ok(ip1), Ok(ip2)) = (a.trim().parse::<std::net::Ipv4Addr>(), b.trim().parse::<std::net::Ipv4Addr>()) {
            return Some(AclSourceMatch::Ipv4(format!("ip saddr {ip1}-{ip2}")));
        }
        if let (Ok(ip1), Ok(ip2)) = (a.trim().parse::<std::net::Ipv6Addr>(), b.trim().parse::<std::net::Ipv6Addr>()) {
            return Some(AclSourceMatch::Ipv6(format!("ip6 saddr {ip1}-{ip2}")));
        }
        return None;
    }
    // Strict IPv4 / IPv6 single IP or CIDR
    if let Some(norm) = parse_strict_cidr(s, false) {
        return Some(AclSourceMatch::Ipv4(format!("ip saddr {norm}")));
    }
    if let Some(norm) = parse_strict_cidr(s, true) {
        return Some(AclSourceMatch::Ipv6(format!("ip6 saddr {norm}")));
    }
    None
}

fn resolve_acl_ports(acl_ports: Option<&str>, global_ports: &Option<String>) -> Option<String> {
    match acl_ports.map(str::trim) {
        None | Some("") | Some("default") => global_ports.clone(),
        Some(raw) if raw.eq_ignore_ascii_case("disable") || raw == "0" => None,
        Some(raw) => format_ports_expr(raw),
    }
}

fn write_acl_redirect_rules(
    s: &mut String,
    acls: &[AclRule],
    tcp_ports: &Option<String>,
    redir_port: u16,
    use_fakedns: bool,
    ipv6_tproxy: bool,
) {
    for acl in acls.iter().filter(|a| a.enabled) {
        let mode = acl.mode.as_str();
        if mode.is_empty() || mode == "default" {
            continue;
        }
        let eff_ports = resolve_acl_ports(acl.tcp_redir_ports.as_deref(), tcp_ports);
        for src in &acl.sources {
            let Some(m_typed) = acl_source_match_expr(src) else { continue };
            let m = m_typed.expr();
            let do_v4 = m_typed.allows_v4();
            let do_v6 = m_typed.allows_v6() && ipv6_tproxy;
            match mode {
                "disable" | "direct" => {
                    let _ = writeln!(s, "    {m} return");
                }
                "global" => {
                    if let Some(ref p) = eff_ports {
                        if use_fakedns {
                            if do_v4 {
                                let _ = writeln!(s, "    {m} ip daddr 198.18.0.0/16 ip protocol tcp redirect to :{redir_port}");
                            }
                            if do_v6 {
                                let _ = writeln!(s, "    {m} ip6 daddr 2001:2::/48 meta nfproto ipv6 meta l4proto tcp redirect to :{redir_port}");
                            }
                        }
                        if do_v4 {
                            let _ = writeln!(s, "    {m} ip protocol tcp tcp dport {p} redirect to :{redir_port}");
                        }
                        if do_v6 {
                            let _ = writeln!(s, "    {m} meta nfproto ipv6 meta l4proto tcp tcp dport {p} redirect to :{redir_port}");
                        }
                    }
                    let _ = writeln!(s, "    {m} return");
                }
                "gfwlist" => {
                    if let Some(ref p) = eff_ports {
                        if use_fakedns {
                            if do_v4 {
                                let _ = writeln!(s, "    {m} ip daddr 198.18.0.0/16 ip protocol tcp redirect to :{redir_port}");
                            }
                            if do_v6 {
                                let _ = writeln!(s, "    {m} ip6 daddr 2001:2::/48 meta nfproto ipv6 meta l4proto tcp redirect to :{redir_port}");
                            }
                        }
                        if do_v4 {
                            let _ = writeln!(s, "    {m} ip daddr @psw_proxy ip protocol tcp tcp dport {p} redirect to :{redir_port}");
                            let _ = writeln!(s, "    {m} ip daddr @psw_proxy_dyn ip protocol tcp tcp dport {p} redirect to :{redir_port}");
                            let _ = writeln!(s, "    {m} ip daddr @psw_gfw ip protocol tcp tcp dport {p} redirect to :{redir_port}");
                        }
                        if do_v6 {
                            let _ = writeln!(s, "    {m} ip6 daddr @psw_proxy6 meta nfproto ipv6 meta l4proto tcp tcp dport {p} redirect to :{redir_port}");
                            let _ = writeln!(s, "    {m} ip6 daddr @psw_proxy_dyn6 meta nfproto ipv6 meta l4proto tcp tcp dport {p} redirect to :{redir_port}");
                            let _ = writeln!(s, "    {m} ip6 daddr @psw_gfw6 meta nfproto ipv6 meta l4proto tcp tcp dport {p} redirect to :{redir_port}");
                        }
                    }
                    let _ = writeln!(s, "    {m} return");
                }
                "chn_whitelist" => {
                    if let Some(ref p) = eff_ports {
                        if use_fakedns {
                            if do_v4 {
                                let _ = writeln!(s, "    {m} ip daddr 198.18.0.0/16 ip protocol tcp redirect to :{redir_port}");
                            }
                            if do_v6 {
                                let _ = writeln!(s, "    {m} ip6 daddr 2001:2::/48 meta nfproto ipv6 meta l4proto tcp redirect to :{redir_port}");
                            }
                        }
                        if do_v4 {
                            let _ = writeln!(s, "    {m} ip daddr @psw_proxy ip protocol tcp tcp dport {p} redirect to :{redir_port}");
                            let _ = writeln!(s, "    {m} ip daddr @psw_proxy_dyn ip protocol tcp tcp dport {p} redirect to :{redir_port}");
                            let _ = writeln!(s, "    {m} ip daddr @psw_gfw ip protocol tcp tcp dport {p} redirect to :{redir_port}");
                            let _ = writeln!(s, "    {m} ip daddr @psw_chn return");
                            let _ = writeln!(s, "    {m} ip daddr @psw_chn_dyn return");
                            let _ = writeln!(s, "    {m} ip protocol tcp tcp dport {p} redirect to :{redir_port}");
                        }
                        if do_v6 {
                            let _ = writeln!(s, "    {m} ip6 daddr @psw_proxy_dyn6 meta nfproto ipv6 meta l4proto tcp tcp dport {p} redirect to :{redir_port}");
                            let _ = writeln!(s, "    {m} ip6 daddr @psw_gfw6 meta nfproto ipv6 meta l4proto tcp tcp dport {p} redirect to :{redir_port}");
                            let _ = writeln!(s, "    {m} ip6 daddr @psw_chn6 return");
                            let _ = writeln!(s, "    {m} ip6 daddr @psw_chn_dyn6 return");
                            let _ = writeln!(s, "    {m} meta nfproto ipv6 meta l4proto tcp tcp dport {p} redirect to :{redir_port}");
                        }
                    }
                    let _ = writeln!(s, "    {m} return");
                }
                _ => {}
            }
        }
    }
}

fn write_acl_tproxy_rules(
    s: &mut String,
    acls: &[AclRule],
    effective_tcp_way: TcpProxyWay,
    tcp_ports: &Option<String>,
    udp_ports: &Option<String>,
    redir_port: u16,
    use_fakedns: bool,
    ipv6_tproxy: bool,
) {
    let do_tcp = effective_tcp_way == TcpProxyWay::Tproxy;
    for acl in acls.iter().filter(|a| a.enabled) {
        let mode = acl.mode.as_str();
        if mode.is_empty() || mode == "default" {
            continue;
        }
        let tcp_p = resolve_acl_ports(acl.tcp_redir_ports.as_deref(), tcp_ports);
        let udp_p = resolve_acl_ports(acl.udp_redir_ports.as_deref(), udp_ports);
        for src in &acl.sources {
            let Some(m_typed) = acl_source_match_expr(src) else { continue };
            let m = m_typed.expr();
            let do_v4 = m_typed.allows_v4();
            let do_v6 = m_typed.allows_v6() && ipv6_tproxy;
            match mode {
                "disable" | "direct" => {
                    let _ = writeln!(s, "    {m} return");
                }
                "global" => {
                    if use_fakedns {
                        if do_v4 {
                            if do_tcp {
                                let _ = writeln!(s, "    {m} ip daddr 198.18.0.0/16 ip protocol tcp meta mark set {TPROXY_MARK} tproxy ip to :{redir_port} accept");
                            }
                            let _ = writeln!(s, "    {m} ip daddr 198.18.0.0/16 ip protocol udp meta mark set {TPROXY_MARK} tproxy ip to :{redir_port} accept");
                        }
                        if do_v6 {
                            if do_tcp {
                                let _ = writeln!(s, "    {m} ip6 daddr 2001:2::/48 meta nfproto ipv6 meta l4proto tcp meta mark set {TPROXY_MARK} tproxy ip6 to :{redir_port} accept");
                            }
                            let _ = writeln!(s, "    {m} ip6 daddr 2001:2::/48 meta nfproto ipv6 meta l4proto udp meta mark set {TPROXY_MARK} tproxy ip6 to :{redir_port} accept");
                        }
                    }
                    if do_tcp {
                        if let Some(ref p) = tcp_p {
                            if do_v4 {
                                let _ = writeln!(s, "    {m} ip protocol tcp tcp dport {p} meta mark set {TPROXY_MARK} tproxy ip to :{redir_port} accept");
                            }
                            if do_v6 {
                                let _ = writeln!(s, "    {m} meta nfproto ipv6 meta l4proto tcp tcp dport {p} meta mark set {TPROXY_MARK} tproxy ip6 to :{redir_port} accept");
                            }
                        }
                    }
                    if let Some(ref p) = udp_p {
                        if do_v4 {
                            let _ = writeln!(s, "    {m} ip protocol udp udp dport {p} meta mark set {TPROXY_MARK} tproxy ip to :{redir_port} accept");
                        }
                        if do_v6 {
                            let _ = writeln!(s, "    {m} meta nfproto ipv6 meta l4proto udp udp dport {p} meta mark set {TPROXY_MARK} tproxy ip6 to :{redir_port} accept");
                        }
                    }
                    let _ = writeln!(s, "    {m} return");
                }
                "gfwlist" => {
                    if use_fakedns {
                        if do_v4 {
                            if do_tcp {
                                let _ = writeln!(s, "    {m} ip daddr 198.18.0.0/16 ip protocol tcp meta mark set {TPROXY_MARK} tproxy ip to :{redir_port} accept");
                            }
                            let _ = writeln!(s, "    {m} ip daddr 198.18.0.0/16 ip protocol udp meta mark set {TPROXY_MARK} tproxy ip to :{redir_port} accept");
                        }
                        if do_v6 {
                            if do_tcp {
                                let _ = writeln!(s, "    {m} ip6 daddr 2001:2::/48 meta nfproto ipv6 meta l4proto tcp meta mark set {TPROXY_MARK} tproxy ip6 to :{redir_port} accept");
                            }
                            let _ = writeln!(s, "    {m} ip6 daddr 2001:2::/48 meta nfproto ipv6 meta l4proto udp meta mark set {TPROXY_MARK} tproxy ip6 to :{redir_port} accept");
                        }
                    }
                    if do_tcp {
                        if let Some(ref p) = tcp_p {
                            if do_v4 {
                                let _ = writeln!(s, "    {m} ip daddr @psw_proxy ip protocol tcp tcp dport {p} meta mark set {TPROXY_MARK} tproxy ip to :{redir_port} accept");
                                let _ = writeln!(s, "    {m} ip daddr @psw_proxy_dyn ip protocol tcp tcp dport {p} meta mark set {TPROXY_MARK} tproxy ip to :{redir_port} accept");
                                let _ = writeln!(s, "    {m} ip daddr @psw_gfw ip protocol tcp tcp dport {p} meta mark set {TPROXY_MARK} tproxy ip to :{redir_port} accept");
                            }
                            if do_v6 {
                                let _ = writeln!(s, "    {m} ip6 daddr @psw_proxy6 meta nfproto ipv6 meta l4proto tcp tcp dport {p} meta mark set {TPROXY_MARK} tproxy ip6 to :{redir_port} accept");
                                let _ = writeln!(s, "    {m} ip6 daddr @psw_proxy_dyn6 meta nfproto ipv6 meta l4proto tcp tcp dport {p} meta mark set {TPROXY_MARK} tproxy ip6 to :{redir_port} accept");
                                let _ = writeln!(s, "    {m} ip6 daddr @psw_gfw6 meta nfproto ipv6 meta l4proto tcp tcp dport {p} meta mark set {TPROXY_MARK} tproxy ip6 to :{redir_port} accept");
                            }
                        }
                    }
                    if let Some(ref p) = udp_p {
                        if do_v4 {
                            let _ = writeln!(s, "    {m} ip daddr @psw_proxy ip protocol udp udp dport {p} meta mark set {TPROXY_MARK} tproxy ip to :{redir_port} accept");
                            let _ = writeln!(s, "    {m} ip daddr @psw_proxy_dyn ip protocol udp udp dport {p} meta mark set {TPROXY_MARK} tproxy ip to :{redir_port} accept");
                            let _ = writeln!(s, "    {m} ip daddr @psw_gfw ip protocol udp udp dport {p} meta mark set {TPROXY_MARK} tproxy ip to :{redir_port} accept");
                        }
                        if do_v6 {
                            let _ = writeln!(s, "    {m} ip6 daddr @psw_proxy6 meta nfproto ipv6 meta l4proto udp udp dport {p} meta mark set {TPROXY_MARK} tproxy ip6 to :{redir_port} accept");
                            let _ = writeln!(s, "    {m} ip6 daddr @psw_proxy_dyn6 meta nfproto ipv6 meta l4proto udp udp dport {p} meta mark set {TPROXY_MARK} tproxy ip6 to :{redir_port} accept");
                            let _ = writeln!(s, "    {m} ip6 daddr @psw_gfw6 meta nfproto ipv6 meta l4proto udp udp dport {p} meta mark set {TPROXY_MARK} tproxy ip6 to :{redir_port} accept");
                        }
                    }
                    let _ = writeln!(s, "    {m} return");
                }
                "chn_whitelist" => {
                    if use_fakedns {
                        if do_v4 {
                            if do_tcp {
                                let _ = writeln!(s, "    {m} ip daddr 198.18.0.0/16 ip protocol tcp meta mark set {TPROXY_MARK} tproxy ip to :{redir_port} accept");
                            }
                            let _ = writeln!(s, "    {m} ip daddr 198.18.0.0/16 ip protocol udp meta mark set {TPROXY_MARK} tproxy ip to :{redir_port} accept");
                        }
                        if do_v6 {
                            if do_tcp {
                                let _ = writeln!(s, "    {m} ip6 daddr 2001:2::/48 meta nfproto ipv6 meta l4proto tcp meta mark set {TPROXY_MARK} tproxy ip6 to :{redir_port} accept");
                            }
                            let _ = writeln!(s, "    {m} ip6 daddr 2001:2::/48 meta nfproto ipv6 meta l4proto udp meta mark set {TPROXY_MARK} tproxy ip6 to :{redir_port} accept");
                        }
                    }
                    if do_tcp {
                        if let Some(ref p) = tcp_p {
                            if do_v4 {
                                let _ = writeln!(s, "    {m} ip daddr @psw_proxy ip protocol tcp tcp dport {p} meta mark set {TPROXY_MARK} tproxy ip to :{redir_port} accept");
                                let _ = writeln!(s, "    {m} ip daddr @psw_proxy_dyn ip protocol tcp tcp dport {p} meta mark set {TPROXY_MARK} tproxy ip to :{redir_port} accept");
                                let _ = writeln!(s, "    {m} ip daddr @psw_gfw ip protocol tcp tcp dport {p} meta mark set {TPROXY_MARK} tproxy ip to :{redir_port} accept");
                            }
                            if do_v6 {
                                let _ = writeln!(s, "    {m} ip6 daddr @psw_proxy6 meta nfproto ipv6 meta l4proto tcp tcp dport {p} meta mark set {TPROXY_MARK} tproxy ip6 to :{redir_port} accept");
                                let _ = writeln!(s, "    {m} ip6 daddr @psw_proxy_dyn6 meta nfproto ipv6 meta l4proto tcp tcp dport {p} meta mark set {TPROXY_MARK} tproxy ip6 to :{redir_port} accept");
                                let _ = writeln!(s, "    {m} ip6 daddr @psw_gfw6 meta nfproto ipv6 meta l4proto tcp tcp dport {p} meta mark set {TPROXY_MARK} tproxy ip6 to :{redir_port} accept");
                            }
                        }
                    }
                    if let Some(ref p) = udp_p {
                        if do_v4 {
                            let _ = writeln!(s, "    {m} ip daddr @psw_proxy ip protocol udp udp dport {p} meta mark set {TPROXY_MARK} tproxy ip to :{redir_port} accept");
                            let _ = writeln!(s, "    {m} ip daddr @psw_proxy_dyn ip protocol udp udp dport {p} meta mark set {TPROXY_MARK} tproxy ip to :{redir_port} accept");
                            let _ = writeln!(s, "    {m} ip daddr @psw_gfw ip protocol udp udp dport {p} meta mark set {TPROXY_MARK} tproxy ip to :{redir_port} accept");
                        }
                        if do_v6 {
                            let _ = writeln!(s, "    {m} ip6 daddr @psw_proxy6 meta nfproto ipv6 meta l4proto udp udp dport {p} meta mark set {TPROXY_MARK} tproxy ip6 to :{redir_port} accept");
                            let _ = writeln!(s, "    {m} ip6 daddr @psw_proxy_dyn6 meta nfproto ipv6 meta l4proto udp udp dport {p} meta mark set {TPROXY_MARK} tproxy ip6 to :{redir_port} accept");
                            let _ = writeln!(s, "    {m} ip6 daddr @psw_gfw6 meta nfproto ipv6 meta l4proto udp udp dport {p} meta mark set {TPROXY_MARK} tproxy ip6 to :{redir_port} accept");
                        }
                    }
                    if do_v4 {
                        let _ = writeln!(s, "    {m} ip daddr @psw_chn return");
                        let _ = writeln!(s, "    {m} ip daddr @psw_chn_dyn return");
                    }
                    if do_v6 {
                        let _ = writeln!(s, "    {m} ip6 daddr @psw_chn6 return");
                        let _ = writeln!(s, "    {m} ip6 daddr @psw_chn_dyn6 return");
                    }
                    if do_tcp {
                        if let Some(ref p) = tcp_p {
                            if do_v4 {
                                let _ = writeln!(s, "    {m} ip protocol tcp tcp dport {p} meta mark set {TPROXY_MARK} tproxy ip to :{redir_port} accept");
                            }
                            if do_v6 {
                                let _ = writeln!(s, "    {m} meta nfproto ipv6 meta l4proto tcp tcp dport {p} meta mark set {TPROXY_MARK} tproxy ip6 to :{redir_port} accept");
                            }
                        }
                    }
                    if let Some(ref p) = udp_p {
                        if do_v4 {
                            let _ = writeln!(s, "    {m} ip protocol udp udp dport {p} meta mark set {TPROXY_MARK} tproxy ip to :{redir_port} accept");
                        }
                        if do_v6 {
                            let _ = writeln!(s, "    {m} meta nfproto ipv6 meta l4proto udp udp dport {p} meta mark set {TPROXY_MARK} tproxy ip6 to :{redir_port} accept");
                        }
                    }
                    let _ = writeln!(s, "    {m} return");
                }
                _ => {}
            }
        }
    }
}

/// Render a complete self-contained nftables script for atomic loading via `nft -f`.
pub fn render_nft_script(input: &NftRenderInput) -> String {
    let mut s = String::with_capacity(16 * 1024);
    let fwd = &input.config.forwarding;
    let proxy = &input.config.proxy;

    let _ = writeln!(s, "table inet {NFT_TABLE}");
    let _ = writeln!(s, "flush table inet {NFT_TABLE}");
    let _ = writeln!(s, "table inet {NFT_TABLE} {{");

    // Static LAN / reserved sets
    let _ = writeln!(
        s,
        "  set psw_lan {{\n    type ipv4_addr\n    flags interval\n    auto-merge\n    elements = {{ 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/4, 240.0.0.0/4 }}\n  }}"
    );
    let _ = writeln!(
        s,
        "  set psw_lan6 {{\n    type ipv6_addr\n    flags interval\n    auto-merge\n    elements = {{ ::/128, ::1/128, ::ffff:0:0/96, 64:ff9b::/96, 100::/64, 2001::/32, fc00::/7, fe80::/10, ff00::/8 }}\n  }}"
    );

    write_set(&mut s, "psw_vps", "ipv4_addr", true, &merge_unique(&input.vps_ipv4, &input.wan_ipv4));
    write_set(&mut s, "psw_vps6", "ipv6_addr", true, &merge_unique(&input.vps_ipv6, &input.wan_ipv6));
    write_set(&mut s, "psw_chn", "ipv4_addr", true, &input.chnroute_ipv4);
    write_set(&mut s, "psw_chn6", "ipv6_addr", true, &input.chnroute_ipv6);
    write_set(&mut s, "psw_direct", "ipv4_addr", true, &input.direct_ipv4);
    write_set(&mut s, "psw_direct6", "ipv6_addr", true, &input.direct_ipv6);
    write_set(&mut s, "psw_proxy", "ipv4_addr", true, &input.proxy_ipv4);
    write_set(&mut s, "psw_proxy6", "ipv6_addr", true, &input.proxy_ipv6);
    write_set(&mut s, "psw_block", "ipv4_addr", true, &input.block_ipv4);
    write_set(&mut s, "psw_block6", "ipv6_addr", true, &input.block_ipv6);

    // Dynamic sets populated by chinadns-ng / dnsmasq nftset (chinadns-ng >= 2024 requires interval+timeout flags)
    let _ = writeln!(s, "  set psw_direct_dyn {{\n    type ipv4_addr\n    flags interval, timeout\n    timeout 2h\n    gc-interval 1h\n  }}");
    let _ = writeln!(s, "  set psw_direct_dyn6 {{\n    type ipv6_addr\n    flags interval, timeout\n    timeout 2h\n    gc-interval 1h\n  }}");
    let _ = writeln!(s, "  set psw_proxy_dyn {{\n    type ipv4_addr\n    flags interval, timeout\n    timeout 2h\n    gc-interval 1h\n  }}");
    let _ = writeln!(s, "  set psw_proxy_dyn6 {{\n    type ipv6_addr\n    flags interval, timeout\n    timeout 2h\n    gc-interval 1h\n  }}");
    let _ = writeln!(s, "  set psw_gfw {{\n    type ipv4_addr\n    flags interval, timeout\n    timeout 2h\n    gc-interval 1h\n  }}");
    let _ = writeln!(s, "  set psw_gfw6 {{\n    type ipv6_addr\n    flags interval, timeout\n    timeout 2h\n    gc-interval 1h\n  }}");
    let _ = writeln!(s, "  set psw_chn_dyn {{\n    type ipv4_addr\n    flags interval, timeout\n    timeout 2h\n    gc-interval 1h\n  }}");
    let _ = writeln!(s, "  set psw_chn_dyn6 {{\n    type ipv6_addr\n    flags interval, timeout\n    timeout 2h\n    gc-interval 1h\n  }}");

    let tcp_ports_expr = format_ports_expr(&fwd.tcp_redir_ports);
    let udp_ports_expr = format_ports_expr(&fwd.udp_redir_ports);
    let tcp_no_redir = format_ports_expr(&fwd.tcp_no_redir_ports);
    let udp_no_redir = format_ports_expr(&fwd.udp_no_redir_ports);
    let udp_drop = format_ports_expr(&fwd.udp_proxy_drop_ports);
    let tcp_drop = format_ports_expr(&fwd.tcp_proxy_drop_ports);

    let tcp_default_proxy = proxy.tcp_proxy_mode == "proxy";
    let udp_default_proxy = proxy.udp_proxy_mode == "proxy";
    let chn_direct = proxy.chn_list == "direct";
    let chn_proxy = proxy.chn_list == "proxy";

    // Helper: emit common skip rules
    let write_bypass = |buf: &mut String| {
        let _ = writeln!(buf, "    meta mark & {DIRECT_MARK_MASK} == {DIRECT_MARK_VAL} return");
        let _ = writeln!(buf, "    ip daddr @psw_lan return");
        let _ = writeln!(buf, "    ip6 daddr @psw_lan6 return");
        let _ = writeln!(buf, "    ip daddr @psw_vps return");
        let _ = writeln!(buf, "    ip6 daddr @psw_vps6 return");
        if proxy.use_block_list {
            if !input.block_ipv4.is_empty() {
                let _ = writeln!(buf, "    ip daddr @psw_block drop");
            }
            if !input.block_ipv6.is_empty() {
                let _ = writeln!(buf, "    ip6 daddr @psw_block6 drop");
            }
        }
        if proxy.use_direct_list {
            let _ = writeln!(buf, "    ip daddr @psw_direct return");
            let _ = writeln!(buf, "    ip6 daddr @psw_direct6 return");
            let _ = writeln!(buf, "    ip daddr @psw_direct_dyn return");
            let _ = writeln!(buf, "    ip6 daddr @psw_direct_dyn6 return");
        }
        if let Some(ref p) = tcp_no_redir {
            let _ = writeln!(buf, "    tcp dport {p} return");
        }
        if let Some(ref p) = udp_no_redir {
            let _ = writeln!(buf, "    udp dport {p} return");
        }
    };

    // 1. NAT prerouting & output (DNS redirect + optional TCP redirect mode)
    let _ = writeln!(s, "  chain prerouting_nat {{");
    let _ = writeln!(s, "    type nat hook prerouting priority dstnat; policy accept;");
    if input.config.acl_enable {
        for acl in input.acls.iter().filter(|a| a.enabled && matches!(a.mode.as_str(), "disable" | "direct")) {
            for src in &acl.sources {
                if let Some(m) = acl_source_match_expr(src) {
                    let _ = writeln!(s, "    {} return", m.expr());
                }
            }
        }
    }
    if input.config.dns.dns_redirect && input.dns_redirect_port > 0 {
        let _ = writeln!(s, "    udp dport 53 redirect to :{}", input.dns_redirect_port);
        let _ = writeln!(s, "    tcp dport 53 redirect to :{}", input.dns_redirect_port);
    }
    if input.effective_tcp_way == TcpProxyWay::Redirect && proxy.client_proxy {
        write_bypass(&mut s);
        if input.config.acl_enable {
            write_acl_redirect_rules(&mut s, &input.acls, &tcp_ports_expr, input.redir_port, input.use_fakedns, fwd.ipv6_tproxy);
        }
        if let Some(ref p) = tcp_ports_expr {
            if input.use_fakedns {
                let _ = writeln!(s, "    ip daddr 198.18.0.0/16 ip protocol tcp redirect to :{}", input.redir_port);
                if fwd.ipv6_tproxy {
                    let _ = writeln!(s, "    ip6 daddr 2001:2::/48 meta nfproto ipv6 meta l4proto tcp redirect to :{}", input.redir_port);
                }
            }
            if proxy.use_proxy_list {
                let _ = writeln!(s, "    ip daddr @psw_proxy ip protocol tcp tcp dport {p} redirect to :{}", input.redir_port);
                let _ = writeln!(s, "    ip daddr @psw_proxy_dyn ip protocol tcp tcp dport {p} redirect to :{}", input.redir_port);
                if fwd.ipv6_tproxy {
                    let _ = writeln!(s, "    ip6 daddr @psw_proxy6 meta nfproto ipv6 meta l4proto tcp tcp dport {p} redirect to :{}", input.redir_port);
                    let _ = writeln!(s, "    ip6 daddr @psw_proxy_dyn6 meta nfproto ipv6 meta l4proto tcp tcp dport {p} redirect to :{}", input.redir_port);
                }
            }
            if proxy.use_gfw_list {
                let _ = writeln!(s, "    ip daddr @psw_gfw ip protocol tcp tcp dport {p} redirect to :{}", input.redir_port);
                if fwd.ipv6_tproxy {
                    let _ = writeln!(s, "    ip6 daddr @psw_gfw6 meta nfproto ipv6 meta l4proto tcp tcp dport {p} redirect to :{}", input.redir_port);
                }
            }
            if chn_direct {
                let _ = writeln!(s, "    ip daddr @psw_chn return");
                let _ = writeln!(s, "    ip daddr @psw_chn_dyn return");
                let _ = writeln!(s, "    ip6 daddr @psw_chn6 return");
                let _ = writeln!(s, "    ip6 daddr @psw_chn_dyn6 return");
            } else if chn_proxy {
                let _ = writeln!(s, "    ip daddr @psw_chn ip protocol tcp tcp dport {p} redirect to :{}", input.redir_port);
                let _ = writeln!(s, "    ip daddr @psw_chn_dyn ip protocol tcp tcp dport {p} redirect to :{}", input.redir_port);
                if fwd.ipv6_tproxy {
                    let _ = writeln!(s, "    ip6 daddr @psw_chn6 meta nfproto ipv6 meta l4proto tcp tcp dport {p} redirect to :{}", input.redir_port);
                    let _ = writeln!(s, "    ip6 daddr @psw_chn_dyn6 meta nfproto ipv6 meta l4proto tcp tcp dport {p} redirect to :{}", input.redir_port);
                }
            }
            if tcp_default_proxy {
                let _ = writeln!(s, "    ip protocol tcp tcp dport {p} redirect to :{}", input.redir_port);
                if fwd.ipv6_tproxy {
                    let _ = writeln!(s, "    meta nfproto ipv6 meta l4proto tcp tcp dport {p} redirect to :{}", input.redir_port);
                }
            }
        }
    }
    let _ = writeln!(s, "  }}");

    let _ = writeln!(s, "  chain output_nat {{");
    let _ = writeln!(s, "    type nat hook output priority dstnat; policy accept;");
    let _ = writeln!(s, "    meta skgid {DIRECT_GID} return");
    let _ = writeln!(s, "    meta mark & {DIRECT_MARK_MASK} == {DIRECT_MARK_VAL} return");
    if input.config.dns.dns_redirect && input.dns_redirect_port > 0 {
        let _ = writeln!(s, "    oif \"lo\" udp dport 53 redirect to :{}", input.dns_redirect_port);
        let _ = writeln!(s, "    oif \"lo\" tcp dport 53 redirect to :{}", input.dns_redirect_port);
    }
    if input.effective_tcp_way == TcpProxyWay::Redirect && proxy.localhost_proxy {
        write_bypass(&mut s);
        if let Some(ref p) = tcp_ports_expr {
            if input.use_fakedns {
                let _ = writeln!(s, "    ip daddr 198.18.0.0/16 ip protocol tcp redirect to :{}", input.redir_port);
                if fwd.ipv6_tproxy {
                    let _ = writeln!(s, "    ip6 daddr 2001:2::/48 meta nfproto ipv6 meta l4proto tcp redirect to :{}", input.redir_port);
                }
            }
            if proxy.use_proxy_list {
                let _ = writeln!(s, "    ip daddr @psw_proxy ip protocol tcp tcp dport {p} redirect to :{}", input.redir_port);
                let _ = writeln!(s, "    ip daddr @psw_proxy_dyn ip protocol tcp tcp dport {p} redirect to :{}", input.redir_port);
                if fwd.ipv6_tproxy {
                    let _ = writeln!(s, "    ip6 daddr @psw_proxy6 meta nfproto ipv6 meta l4proto tcp tcp dport {p} redirect to :{}", input.redir_port);
                    let _ = writeln!(s, "    ip6 daddr @psw_proxy_dyn6 meta nfproto ipv6 meta l4proto tcp tcp dport {p} redirect to :{}", input.redir_port);
                }
            }
            if proxy.use_gfw_list {
                let _ = writeln!(s, "    ip daddr @psw_gfw ip protocol tcp tcp dport {p} redirect to :{}", input.redir_port);
                if fwd.ipv6_tproxy {
                    let _ = writeln!(s, "    ip6 daddr @psw_gfw6 meta nfproto ipv6 meta l4proto tcp tcp dport {p} redirect to :{}", input.redir_port);
                }
            }
            if chn_direct {
                let _ = writeln!(s, "    ip daddr @psw_chn return");
                let _ = writeln!(s, "    ip daddr @psw_chn_dyn return");
                let _ = writeln!(s, "    ip6 daddr @psw_chn6 return");
                let _ = writeln!(s, "    ip6 daddr @psw_chn_dyn6 return");
            } else if chn_proxy {
                let _ = writeln!(s, "    ip daddr @psw_chn ip protocol tcp tcp dport {p} redirect to :{}", input.redir_port);
                let _ = writeln!(s, "    ip daddr @psw_chn_dyn ip protocol tcp tcp dport {p} redirect to :{}", input.redir_port);
                if fwd.ipv6_tproxy {
                    let _ = writeln!(s, "    ip6 daddr @psw_chn6 meta nfproto ipv6 meta l4proto tcp tcp dport {p} redirect to :{}", input.redir_port);
                    let _ = writeln!(s, "    ip6 daddr @psw_chn_dyn6 meta nfproto ipv6 meta l4proto tcp tcp dport {p} redirect to :{}", input.redir_port);
                }
            }
            if tcp_default_proxy {
                let _ = writeln!(s, "    ip protocol tcp tcp dport {p} redirect to :{}", input.redir_port);
                if fwd.ipv6_tproxy {
                    let _ = writeln!(s, "    meta nfproto ipv6 meta l4proto tcp tcp dport {p} redirect to :{}", input.redir_port);
                }
            }
        }
    }
    let _ = writeln!(s, "  }}");

    // 2. Mangle prerouting (TProxy for LAN TCP+UDP & loopback re-routed localhost traffic)
    let _ = writeln!(s, "  chain prerouting_mangle {{");
    let _ = writeln!(s, "    type filter hook prerouting priority mangle; policy accept;");
    // Existing transparent sockets
    let _ = writeln!(s, "    meta l4proto tcp socket transparent 1 meta mark set {TPROXY_MARK} accept");
    let _ = writeln!(s, "    meta l4proto udp socket transparent 1 meta mark set {TPROXY_MARK} accept");
    // Localhost packets re-routed via table 101 -> lo
    if input.effective_tcp_way == TcpProxyWay::Tproxy {
        let _ = writeln!(
            s,
            "    iif \"lo\" ip protocol tcp meta mark {TPROXY_MARK} tproxy ip to :{} accept",
            input.redir_port
        );
        if fwd.ipv6_tproxy {
            let _ = writeln!(
                s,
                "    iif \"lo\" meta nfproto ipv6 meta l4proto tcp meta mark {TPROXY_MARK} tproxy ip6 to :{} accept",
                input.redir_port
            );
        }
    }
    let _ = writeln!(
        s,
        "    iif \"lo\" ip protocol udp meta mark {TPROXY_MARK} tproxy ip to :{} accept",
        input.redir_port
    );
    if fwd.ipv6_tproxy {
        let _ = writeln!(
            s,
            "    iif \"lo\" meta nfproto ipv6 meta l4proto udp meta mark {TPROXY_MARK} tproxy ip6 to :{} accept",
            input.redir_port
        );
    }

    if proxy.client_proxy {
        write_bypass(&mut s);
        if input.config.acl_enable {
            write_acl_tproxy_rules(
                &mut s,
                &input.acls,
                input.effective_tcp_way,
                &tcp_ports_expr,
                &udp_ports_expr,
                input.redir_port,
                input.use_fakedns,
                fwd.ipv6_tproxy,
            );
        }

        // FakeIP capture
        if input.use_fakedns {
            if input.effective_tcp_way == TcpProxyWay::Tproxy {
                let _ = writeln!(
                    s,
                    "    ip daddr 198.18.0.0/16 ip protocol tcp meta mark set {TPROXY_MARK} tproxy ip to :{} accept",
                    input.redir_port
                );
                if fwd.ipv6_tproxy {
                    let _ = writeln!(
                        s,
                        "    ip6 daddr 2001:2::/48 meta nfproto ipv6 meta l4proto tcp meta mark set {TPROXY_MARK} tproxy ip6 to :{} accept",
                        input.redir_port
                    );
                }
            }
            let _ = writeln!(
                s,
                "    ip daddr 198.18.0.0/16 ip protocol udp meta mark set {TPROXY_MARK} tproxy ip to :{} accept",
                input.redir_port
            );
            if fwd.ipv6_tproxy {
                let _ = writeln!(
                    s,
                    "    ip6 daddr 2001:2::/48 meta nfproto ipv6 meta l4proto udp meta mark set {TPROXY_MARK} tproxy ip6 to :{} accept",
                    input.redir_port
                );
            }
        }

        // Explicit proxy & gfw sets
        if input.effective_tcp_way == TcpProxyWay::Tproxy {
            if let Some(ref p) = tcp_ports_expr {
                if proxy.use_proxy_list {
                    let _ = writeln!(
                        s,
                        "    ip daddr @psw_proxy ip protocol tcp tcp dport {p} meta mark set {TPROXY_MARK} tproxy ip to :{} accept",
                        input.redir_port
                    );
                    let _ = writeln!(
                        s,
                        "    ip daddr @psw_proxy_dyn ip protocol tcp tcp dport {p} meta mark set {TPROXY_MARK} tproxy ip to :{} accept",
                        input.redir_port
                    );
                    if fwd.ipv6_tproxy {
                        let _ = writeln!(
                            s,
                            "    ip6 daddr @psw_proxy6 meta nfproto ipv6 meta l4proto tcp tcp dport {p} meta mark set {TPROXY_MARK} tproxy ip6 to :{} accept",
                            input.redir_port
                        );
                        let _ = writeln!(
                            s,
                            "    ip6 daddr @psw_proxy_dyn6 meta nfproto ipv6 meta l4proto tcp tcp dport {p} meta mark set {TPROXY_MARK} tproxy ip6 to :{} accept",
                            input.redir_port
                        );
                    }
                }
                if proxy.use_gfw_list {
                    let _ = writeln!(
                        s,
                        "    ip daddr @psw_gfw ip protocol tcp tcp dport {p} meta mark set {TPROXY_MARK} tproxy ip to :{} accept",
                        input.redir_port
                    );
                    if fwd.ipv6_tproxy {
                        let _ = writeln!(
                            s,
                            "    ip6 daddr @psw_gfw6 meta nfproto ipv6 meta l4proto tcp tcp dport {p} meta mark set {TPROXY_MARK} tproxy ip6 to :{} accept",
                            input.redir_port
                        );
                    }
                }
            }
        }
        if let Some(ref p) = udp_ports_expr {
            if proxy.use_proxy_list {
                let _ = writeln!(
                    s,
                    "    ip daddr @psw_proxy ip protocol udp udp dport {p} meta mark set {TPROXY_MARK} tproxy ip to :{} accept",
                    input.redir_port
                );
                let _ = writeln!(
                    s,
                    "    ip daddr @psw_proxy_dyn ip protocol udp udp dport {p} meta mark set {TPROXY_MARK} tproxy ip to :{} accept",
                    input.redir_port
                );
                if fwd.ipv6_tproxy {
                    let _ = writeln!(
                        s,
                        "    ip6 daddr @psw_proxy6 meta nfproto ipv6 meta l4proto udp udp dport {p} meta mark set {TPROXY_MARK} tproxy ip6 to :{} accept",
                        input.redir_port
                    );
                    let _ = writeln!(
                        s,
                        "    ip6 daddr @psw_proxy_dyn6 meta nfproto ipv6 meta l4proto udp udp dport {p} meta mark set {TPROXY_MARK} tproxy ip6 to :{} accept",
                        input.redir_port
                    );
                }
            }
            if proxy.use_gfw_list {
                let _ = writeln!(
                    s,
                    "    ip daddr @psw_gfw ip protocol udp udp dport {p} meta mark set {TPROXY_MARK} tproxy ip to :{} accept",
                    input.redir_port
                );
                if fwd.ipv6_tproxy {
                    let _ = writeln!(
                        s,
                        "    ip6 daddr @psw_gfw6 meta nfproto ipv6 meta l4proto udp udp dport {p} meta mark set {TPROXY_MARK} tproxy ip6 to :{} accept",
                        input.redir_port
                    );
                }
            }
        }

        // CN bypass / proxy (return-to-China preset)
        if chn_direct {
            let _ = writeln!(s, "    ip daddr @psw_chn return");
            let _ = writeln!(s, "    ip daddr @psw_chn_dyn return");
            if fwd.ipv6_tproxy {
                let _ = writeln!(s, "    ip6 daddr @psw_chn6 return");
                let _ = writeln!(s, "    ip6 daddr @psw_chn_dyn6 return");
            }
            // Drop configured proxy ports (e.g. QUIC UDP/443) ONLY AFTER static & dynamic CN bypass sets,
            // strictly qualified by address family so IPv6 direct traffic is NEVER dropped when ipv6_tproxy=false.
            if let Some(ref dp) = tcp_drop {
                let _ = writeln!(s, "    ip protocol tcp tcp dport {dp} drop");
                if fwd.ipv6_tproxy {
                    let _ = writeln!(s, "    meta nfproto ipv6 meta l4proto tcp tcp dport {dp} drop");
                }
            }
            if let Some(ref dp) = udp_drop {
                let _ = writeln!(s, "    ip protocol udp udp dport {dp} drop");
                if fwd.ipv6_tproxy {
                    let _ = writeln!(s, "    meta nfproto ipv6 meta l4proto udp udp dport {dp} drop");
                }
            }
        } else if chn_proxy {
            if input.effective_tcp_way == TcpProxyWay::Tproxy {
                if let Some(ref p) = tcp_ports_expr {
                    let _ = writeln!(
                        s,
                        "    ip daddr @psw_chn ip protocol tcp tcp dport {p} meta mark set {TPROXY_MARK} tproxy ip to :{} accept",
                        input.redir_port
                    );
                    let _ = writeln!(
                        s,
                        "    ip daddr @psw_chn_dyn ip protocol tcp tcp dport {p} meta mark set {TPROXY_MARK} tproxy ip to :{} accept",
                        input.redir_port
                    );
                    if fwd.ipv6_tproxy {
                        let _ = writeln!(
                            s,
                            "    ip6 daddr @psw_chn6 meta nfproto ipv6 meta l4proto tcp tcp dport {p} meta mark set {TPROXY_MARK} tproxy ip6 to :{} accept",
                            input.redir_port
                        );
                        let _ = writeln!(
                            s,
                            "    ip6 daddr @psw_chn_dyn6 meta nfproto ipv6 meta l4proto tcp tcp dport {p} meta mark set {TPROXY_MARK} tproxy ip6 to :{} accept",
                            input.redir_port
                        );
                    }
                }
            }
            if let Some(ref p) = udp_ports_expr {
                let _ = writeln!(
                    s,
                    "    ip daddr @psw_chn ip protocol udp udp dport {p} meta mark set {TPROXY_MARK} tproxy ip to :{} accept",
                    input.redir_port
                );
                let _ = writeln!(
                    s,
                    "    ip daddr @psw_chn_dyn ip protocol udp udp dport {p} meta mark set {TPROXY_MARK} tproxy ip to :{} accept",
                    input.redir_port
                );
                if fwd.ipv6_tproxy {
                    let _ = writeln!(
                        s,
                        "    ip6 daddr @psw_chn6 meta nfproto ipv6 meta l4proto udp udp dport {p} meta mark set {TPROXY_MARK} tproxy ip6 to :{} accept",
                        input.redir_port
                    );
                    let _ = writeln!(
                        s,
                        "    ip6 daddr @psw_chn_dyn6 meta nfproto ipv6 meta l4proto udp udp dport {p} meta mark set {TPROXY_MARK} tproxy ip6 to :{} accept",
                        input.redir_port
                    );
                }
            }
        }

        // Default proxy
        if input.effective_tcp_way == TcpProxyWay::Tproxy && tcp_default_proxy {
            if let Some(ref p) = tcp_ports_expr {
                let _ = writeln!(
                    s,
                    "    ip protocol tcp tcp dport {p} meta mark set {TPROXY_MARK} tproxy ip to :{} accept",
                    input.redir_port
                );
                if fwd.ipv6_tproxy {
                    let _ = writeln!(
                        s,
                        "    meta nfproto ipv6 meta l4proto tcp tcp dport {p} meta mark set {TPROXY_MARK} tproxy ip6 to :{} accept",
                        input.redir_port
                    );
                }
            }
        }
        if udp_default_proxy {
            if let Some(ref p) = udp_ports_expr {
                let _ = writeln!(
                    s,
                    "    ip protocol udp udp dport {p} meta mark set {TPROXY_MARK} tproxy ip to :{} accept",
                    input.redir_port
                );
                if fwd.ipv6_tproxy {
                    let _ = writeln!(
                        s,
                        "    meta nfproto ipv6 meta l4proto udp udp dport {p} meta mark set {TPROXY_MARK} tproxy ip6 to :{} accept",
                        input.redir_port
                    );
                }
            }
        }
    }
    let _ = writeln!(s, "  }}");

    // 3. Mangle output (router localhost TProxy)
    let _ = writeln!(s, "  chain output_mangle {{");
    let _ = writeln!(s, "    type route hook output priority mangle; policy accept;");
    let _ = writeln!(s, "    meta skgid {DIRECT_GID} return");
    if proxy.localhost_proxy {
        write_bypass(&mut s);

        if input.use_fakedns {
            if input.effective_tcp_way == TcpProxyWay::Tproxy {
                let _ = writeln!(s, "    ip daddr 198.18.0.0/16 ip protocol tcp meta mark set {TPROXY_MARK} return");
                if fwd.ipv6_tproxy {
                    let _ = writeln!(s, "    ip6 daddr 2001:2::/48 meta nfproto ipv6 meta l4proto tcp meta mark set {TPROXY_MARK} return");
                }
            }
            let _ = writeln!(s, "    ip daddr 198.18.0.0/16 ip protocol udp meta mark set {TPROXY_MARK} return");
            if fwd.ipv6_tproxy {
                let _ = writeln!(s, "    ip6 daddr 2001:2::/48 meta nfproto ipv6 meta l4proto udp meta mark set {TPROXY_MARK} return");
            }
        }
        if input.effective_tcp_way == TcpProxyWay::Tproxy {
            if let Some(ref p) = tcp_ports_expr {
                if proxy.use_proxy_list {
                    let _ = writeln!(s, "    ip daddr @psw_proxy ip protocol tcp tcp dport {p} meta mark set {TPROXY_MARK} return");
                    let _ = writeln!(s, "    ip daddr @psw_proxy_dyn ip protocol tcp tcp dport {p} meta mark set {TPROXY_MARK} return");
                    if fwd.ipv6_tproxy {
                        let _ = writeln!(s, "    ip6 daddr @psw_proxy6 meta nfproto ipv6 meta l4proto tcp tcp dport {p} meta mark set {TPROXY_MARK} return");
                        let _ = writeln!(s, "    ip6 daddr @psw_proxy_dyn6 meta nfproto ipv6 meta l4proto tcp tcp dport {p} meta mark set {TPROXY_MARK} return");
                    }
                }
                if proxy.use_gfw_list {
                    let _ = writeln!(s, "    ip daddr @psw_gfw ip protocol tcp tcp dport {p} meta mark set {TPROXY_MARK} return");
                    if fwd.ipv6_tproxy {
                        let _ = writeln!(s, "    ip6 daddr @psw_gfw6 meta nfproto ipv6 meta l4proto tcp tcp dport {p} meta mark set {TPROXY_MARK} return");
                    }
                }
            }
        }
        if let Some(ref p) = udp_ports_expr {
            if proxy.use_proxy_list {
                let _ = writeln!(s, "    ip daddr @psw_proxy ip protocol udp udp dport {p} meta mark set {TPROXY_MARK} return");
                let _ = writeln!(s, "    ip daddr @psw_proxy_dyn ip protocol udp udp dport {p} meta mark set {TPROXY_MARK} return");
                if fwd.ipv6_tproxy {
                    let _ = writeln!(s, "    ip6 daddr @psw_proxy6 meta nfproto ipv6 meta l4proto udp udp dport {p} meta mark set {TPROXY_MARK} return");
                    let _ = writeln!(s, "    ip6 daddr @psw_proxy_dyn6 meta nfproto ipv6 meta l4proto udp udp dport {p} meta mark set {TPROXY_MARK} return");
                }
            }
            if proxy.use_gfw_list {
                let _ = writeln!(s, "    ip daddr @psw_gfw ip protocol udp udp dport {p} meta mark set {TPROXY_MARK} return");
                if fwd.ipv6_tproxy {
                    let _ = writeln!(s, "    ip6 daddr @psw_gfw6 meta nfproto ipv6 meta l4proto udp udp dport {p} meta mark set {TPROXY_MARK} return");
                }
            }
        }
        if chn_direct {
            let _ = writeln!(s, "    ip daddr @psw_chn return");
            let _ = writeln!(s, "    ip daddr @psw_chn_dyn return");
            if fwd.ipv6_tproxy {
                let _ = writeln!(s, "    ip6 daddr @psw_chn6 return");
                let _ = writeln!(s, "    ip6 daddr @psw_chn_dyn6 return");
            }
        } else if chn_proxy {
            if input.effective_tcp_way == TcpProxyWay::Tproxy {
                if let Some(ref p) = tcp_ports_expr {
                    let _ = writeln!(s, "    ip daddr @psw_chn ip protocol tcp tcp dport {p} meta mark set {TPROXY_MARK} return");
                    let _ = writeln!(s, "    ip daddr @psw_chn_dyn ip protocol tcp tcp dport {p} meta mark set {TPROXY_MARK} return");
                    if fwd.ipv6_tproxy {
                        let _ = writeln!(s, "    ip6 daddr @psw_chn6 meta nfproto ipv6 meta l4proto tcp tcp dport {p} meta mark set {TPROXY_MARK} return");
                        let _ = writeln!(s, "    ip6 daddr @psw_chn_dyn6 meta nfproto ipv6 meta l4proto tcp tcp dport {p} meta mark set {TPROXY_MARK} return");
                    }
                }
            }
            if let Some(ref p) = udp_ports_expr {
                let _ = writeln!(s, "    ip daddr @psw_chn ip protocol udp udp dport {p} meta mark set {TPROXY_MARK} return");
                let _ = writeln!(s, "    ip daddr @psw_chn_dyn ip protocol udp udp dport {p} meta mark set {TPROXY_MARK} return");
                if fwd.ipv6_tproxy {
                    let _ = writeln!(s, "    ip6 daddr @psw_chn6 meta nfproto ipv6 meta l4proto udp udp dport {p} meta mark set {TPROXY_MARK} return");
                    let _ = writeln!(s, "    ip6 daddr @psw_chn_dyn6 meta nfproto ipv6 meta l4proto udp udp dport {p} meta mark set {TPROXY_MARK} return");
                }
            }
        }
        if input.effective_tcp_way == TcpProxyWay::Tproxy && tcp_default_proxy {
            if let Some(ref p) = tcp_ports_expr {
                let _ = writeln!(s, "    ip protocol tcp tcp dport {p} meta mark set {TPROXY_MARK} return");
                if fwd.ipv6_tproxy {
                    let _ = writeln!(s, "    meta nfproto ipv6 meta l4proto tcp tcp dport {p} meta mark set {TPROXY_MARK} return");
                }
            }
        }
        if udp_default_proxy {
            if let Some(ref p) = udp_ports_expr {
                let _ = writeln!(s, "    ip protocol udp udp dport {p} meta mark set {TPROXY_MARK} return");
                if fwd.ipv6_tproxy {
                    let _ = writeln!(s, "    meta nfproto ipv6 meta l4proto udp udp dport {p} meta mark set {TPROXY_MARK} return");
                }
            }
        }
    }
    let _ = writeln!(s, "  }}");

    let _ = writeln!(s, "}}");
    s
}

/// Ownership record of the exact network resources installed by PassWall-RS.
/// Teardown only deletes resources recorded as owned here, never touching
/// routes/rules belonging to other services or issuing commands when nothing was applied.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppliedNetwork {
    pub route_table: u32,
    pub nft_table_created: bool,
    pub v4_rule_added: bool,
    pub v4_route_added: bool,
    pub v6_rule_added: bool,
    pub v6_route_added: bool,
}

impl AppliedNetwork {
    pub fn has_any(&self) -> bool {
        self.nft_table_created
            || self.v4_rule_added
            || self.v4_route_added
            || self.v6_rule_added
            || self.v6_route_added
    }
}

/// Build the exact reverse-order teardown commands for the recorded `AppliedNetwork`.
/// Never flushes an entire routing table and never emits commands for unowned resources.
pub fn build_teardown_commands_for_applied(applied: &AppliedNetwork) -> Vec<(&'static str, Vec<String>)> {
    let mut cmds = Vec::new();
    let tbl = applied.route_table.to_string();
    let valid_tbl = applied.route_table != 0 && !matches!(applied.route_table, 253 | 254 | 255);
    if valid_tbl && applied.v6_route_added {
        cmds.push((
            "ip",
            vec![
                "-6".into(),
                "route".into(),
                "del".into(),
                "local".into(),
                "::/0".into(),
                "dev".into(),
                "lo".into(),
                "table".into(),
                tbl.clone(),
            ],
        ));
    }
    if valid_tbl && applied.v6_rule_added {
        cmds.push((
            "ip",
            vec![
                "-6".into(),
                "rule".into(),
                "del".into(),
                "fwmark".into(),
                TPROXY_MARK.into(),
                "lookup".into(),
                tbl.clone(),
            ],
        ));
    }
    if valid_tbl && applied.v4_route_added {
        cmds.push((
            "ip",
            vec![
                "route".into(),
                "del".into(),
                "local".into(),
                "0.0.0.0/0".into(),
                "dev".into(),
                "lo".into(),
                "table".into(),
                tbl.clone(),
            ],
        ));
    }
    if valid_tbl && applied.v4_rule_added {
        cmds.push((
            "ip",
            vec![
                "rule".into(),
                "del".into(),
                "fwmark".into(),
                TPROXY_MARK.into(),
                "lookup".into(),
                tbl,
            ],
        ));
    }
    if applied.nft_table_created {
        cmds.push((
            "nft",
            vec!["delete".into(), "table".into(), "inet".into(), NFT_TABLE.into()],
        ));
    }
    cmds
}

/// Build the full PassWall-RS teardown command sequence for a given `route_table`.
/// Only removes PassWall-RS's own nft table, fwmark policy rules, and local-lo TProxy routes;
/// never flushes the entire routing table.
pub fn build_teardown_commands(route_table: u32) -> Vec<(&'static str, Vec<String>)> {
    build_teardown_commands_for_applied(&AppliedNetwork {
        route_table,
        nft_table_created: true,
        v4_rule_added: true,
        v4_route_added: true,
        v6_rule_added: true,
        v6_route_added: true,
    })
}

fn default_cmd_runner(bin: &str, args: &[&str]) -> Result<(), NetError> {
    let out = Command::new(bin).args(args).output()?;
    if !out.status.success() {
        return Err(NetError::CommandFailed {
            cmd: format!("{bin} {}", args.join(" ")),
            stderr: String::from_utf8_lossy(&out.stderr).trim().to_string(),
        });
    }
    Ok(())
}

/// Apply rendered nftables script and policy routing using an injectable command runner.
/// Handles both command spawn I/O errors (e.g. missing binary) and non-zero exit statuses
/// by rolling back every resource already created in reverse order.
pub fn apply_nft_with_runner<F>(
    script_path: &Path,
    ipv6_tproxy: bool,
    route_table: u32,
    mut run: F,
) -> Result<AppliedNetwork, NetError>
where
    F: FnMut(&str, &[&str]) -> Result<(), NetError>,
{
    if route_table == 0 || matches!(route_table, 253 | 254 | 255) {
        return Err(NetError::Conflict(format!(
            "Invalid policy routing table {route_table}"
        )));
    }
    let tbl = route_table.to_string();
    let script_str = script_path.display().to_string();
    let mut applied = AppliedNetwork {
        route_table,
        nft_table_created: false,
        v4_rule_added: false,
        v4_route_added: false,
        v6_rule_added: false,
        v6_route_added: false,
    };

    let rollback_or_err = |cause: NetError, a: &AppliedNetwork, runner: &mut F| -> NetError {
        let td = teardown_applied_with_runner(a, runner);
        if td.is_clean() {
            cause
        } else {
            NetError::ApplyRollbackIncomplete {
                cause: cause.to_string(),
                remaining: td.remaining,
                teardown_errors: td.errors,
            }
        }
    };

    run("nft", &["-f", &script_str])?;
    applied.nft_table_created = true;

    // Best-effort dedupe of our own fwmark rule before adding
    let _ = run("ip", &["rule", "del", "fwmark", TPROXY_MARK, "lookup", &tbl]);
    if let Err(e) = run("ip", &["rule", "add", "fwmark", TPROXY_MARK, "lookup", &tbl]) {
        return Err(rollback_or_err(e, &applied, &mut run));
    }
    applied.v4_rule_added = true;

    if let Err(e) = run(
        "ip",
        &["route", "replace", "local", "0.0.0.0/0", "dev", "lo", "table", &tbl],
    ) {
        return Err(rollback_or_err(e, &applied, &mut run));
    }
    applied.v4_route_added = true;

    if ipv6_tproxy {
        let _ = run(
            "ip",
            &["-6", "rule", "del", "fwmark", TPROXY_MARK, "lookup", &tbl],
        );
        if let Err(e) = run(
            "ip",
            &["-6", "rule", "add", "fwmark", TPROXY_MARK, "lookup", &tbl],
        ) {
            return Err(rollback_or_err(e, &applied, &mut run));
        }
        applied.v6_rule_added = true;

        if let Err(e) = run(
            "ip",
            &["-6", "route", "replace", "local", "::/0", "dev", "lo", "table", &tbl],
        ) {
            return Err(rollback_or_err(e, &applied, &mut run));
        }
        applied.v6_route_added = true;
    }

    Ok(applied)
}

/// Apply rendered nftables script atomically via `nft -f` and install TProxy policy routing.
/// Checks both IPv4 and IPv6 command execution/exit status and rolls back any partial changes on error.
pub fn apply_nft(
    script_path: &Path,
    ipv6_tproxy: bool,
    route_table: u32,
) -> Result<AppliedNetwork, NetError> {
    apply_nft_with_runner(script_path, ipv6_tproxy, route_table, default_cmd_runner)
}

/// Result of tearing down owned network resources.
/// Tracks which items were removed or confirmed absent, and retains any failed/unverified items
/// in `remaining` so callers can keep the ownership marker and allow safe retry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TeardownReport {
    pub remaining: AppliedNetwork,
    pub errors: Vec<String>,
    pub cleaned_count: usize,
    pub not_found_count: usize,
}

impl TeardownReport {
    pub fn is_clean(&self) -> bool {
        !self.remaining.has_any() && self.errors.is_empty()
    }
}

fn is_already_absent_stderr(stderr: &str) -> bool {
    let lower = stderr.to_ascii_lowercase();
    lower.contains("no such file or directory")
        || lower.contains("no such process")
        || lower.contains("does not exist")
        || lower.contains("not found")
}

/// Tear down only the exact network resources recorded in `applied` (in reverse creation order)
/// using an injectable command runner. Only removes resources that succeeded or were confirmed
/// absent; retains failed/unverified resources in `TeardownReport::remaining`.
pub fn teardown_applied_with_runner<F>(applied: &AppliedNetwork, mut run: F) -> TeardownReport
where
    F: FnMut(&str, &[&str]) -> Result<(), NetError>,
{
    let mut remaining = applied.clone();
    let mut errors = Vec::new();
    let mut cleaned_count = 0usize;
    let mut not_found_count = 0usize;

    if !applied.has_any() {
        return TeardownReport {
            remaining,
            errors,
            cleaned_count,
            not_found_count,
        };
    }

    let tbl = applied.route_table.to_string();
    let valid_tbl = applied.route_table != 0 && !matches!(applied.route_table, 253 | 254 | 255);

    let mut run_step = |flag: &mut bool, bin: &str, args: &[&str]| {
        if !*flag {
            return;
        }
        match run(bin, args) {
            Ok(()) => {
                *flag = false;
                cleaned_count += 1;
            }
            Err(NetError::CommandFailed { stderr, .. }) if is_already_absent_stderr(&stderr) => {
                *flag = false;
                not_found_count += 1;
            }
            Err(e) => {
                errors.push(format!("{bin} {}: {e}", args.join(" ")));
            }
        }
    };

    if valid_tbl {
        run_step(
            &mut remaining.v6_route_added,
            "ip",
            &["-6", "route", "del", "local", "::/0", "dev", "lo", "table", &tbl],
        );
        run_step(
            &mut remaining.v6_rule_added,
            "ip",
            &["-6", "rule", "del", "fwmark", TPROXY_MARK, "lookup", &tbl],
        );
        run_step(
            &mut remaining.v4_route_added,
            "ip",
            &["route", "del", "local", "0.0.0.0/0", "dev", "lo", "table", &tbl],
        );
        run_step(
            &mut remaining.v4_rule_added,
            "ip",
            &["rule", "del", "fwmark", TPROXY_MARK, "lookup", &tbl],
        );
    } else {
        remaining.v6_route_added = false;
        remaining.v6_rule_added = false;
        remaining.v4_route_added = false;
        remaining.v4_rule_added = false;
    }

    run_step(
        &mut remaining.nft_table_created,
        "nft",
        &["delete", "table", "inet", NFT_TABLE],
    );

    TeardownReport {
        remaining,
        errors,
        cleaned_count,
        not_found_count,
    }
}

/// Tear down only the exact network resources recorded in `applied` (in reverse creation order).
pub fn teardown_applied(applied: &AppliedNetwork) -> TeardownReport {
    teardown_applied_with_runner(applied, default_cmd_runner)
}

/// Tear down `inet passwall_rs` table and PassWall-RS policy routes cleanly
/// without flushing unrelated routes in `route_table`.
pub fn teardown_nft(route_table: u32) {
    if route_table == 0 || matches!(route_table, 253 | 254 | 255) {
        let _ = Command::new("nft")
            .args(["delete", "table", "inet", NFT_TABLE])
            .status();
        return;
    }
    for (bin, args) in build_teardown_commands(route_table) {
        let _ = Command::new(bin).args(&args).status();
    }
}

pub fn load_ip_list_file(path: &Path, ipv6: bool) -> Vec<String> {
    let Ok(text) = fs::read_to_string(path) else {
        return Vec::new();
    };
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with("//") {
            continue;
        }
        if let Some(norm) = parse_strict_cidr(trimmed, ipv6) {
            if seen.insert(norm.clone()) {
                out.push(norm);
            }
        }
    }
    out
}

pub fn resolve_hosts_to_ips(hosts: &[String]) -> (Vec<String>, Vec<String>) {
    let mut v4 = BTreeSet::new();
    let mut v6 = BTreeSet::new();
    for h in hosts {
        let clean = h.trim().trim_start_matches('[').trim_end_matches(']');
        if clean.is_empty() {
            continue;
        }
        if let Ok(ip) = clean.parse::<IpAddr>() {
            match ip {
                IpAddr::V4(a) => { v4.insert(a.to_string()); }
                IpAddr::V6(a) => { v6.insert(a.to_string()); }
            }
            continue;
        }
        if let Ok(addrs) = (clean, 443u16).to_socket_addrs() {
            for sa in addrs {
                match sa.ip() {
                    IpAddr::V4(a) => { v4.insert(a.to_string()); }
                    IpAddr::V6(a) => { v6.insert(a.to_string()); }
                }
            }
        }
    }
    (v4.into_iter().collect(), v6.into_iter().collect())
}

fn write_set(buf: &mut String, name: &str, ty: &str, interval: bool, items: &[String]) {
    let _ = writeln!(buf, "  set {name} {{");
    let _ = writeln!(buf, "    type {ty}");
    if interval {
        let _ = writeln!(buf, "    flags interval");
        let _ = writeln!(buf, "    auto-merge");
    }
    if !items.is_empty() {
        let _ = write!(buf, "    elements = {{ ");
        for (idx, item) in items.iter().enumerate() {
            if idx > 0 {
                let _ = write!(buf, ", ");
            }
            let _ = write!(buf, "{item}");
        }
        let _ = writeln!(buf, " }}");
    }
    let _ = writeln!(buf, "  }}");
}

fn merge_unique(a: &[String], b: &[String]) -> Vec<String> {
    let mut set = BTreeSet::new();
    for x in a.iter().chain(b.iter()) {
        if !x.trim().is_empty() {
            set.insert(x.trim().to_string());
        }
    }
    set.into_iter().collect()
}

fn format_ports_expr(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("disable") {
        return None;
    }
    let parts: Vec<String> = trimmed
        .split(',')
        .map(|p| p.trim().replace(':', "-"))
        .filter(|p| !p.is_empty())
        .collect();
    if parts.is_empty() {
        None
    } else {
        Some(format!("{{ {} }}", parts.join(", ")))
    }
}
