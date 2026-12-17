use crate::NetError;
use pw_model::{AclRule, GlobalConfig, TcpProxyWay};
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
    pub proxy_ipv4: Vec<String>,
    pub block_ipv4: Vec<String>,
    pub acls: Vec<AclRule>,
    pub use_fakedns: bool,
}

fn acl_source_match_expr(src: &str) -> Option<String> {
    let s = src.trim();
    if s.is_empty() {
        return None;
    }
    // MAC address: aa:bb:cc:dd:ee:ff
    let parts: Vec<&str> = s.split(':').collect();
    if parts.len() == 6 && parts.iter().all(|p| p.len() == 2 && p.chars().all(|c| c.is_ascii_hexdigit())) {
        return Some(format!("ether saddr {}", s.to_ascii_lowercase()));
    }
    // IPv4 / IPv4 CIDR / IPv4 range
    let base = s.split('/').next().unwrap_or(s).split('-').next().unwrap_or(s);
    if base.parse::<std::net::Ipv4Addr>().is_ok() {
        return Some(format!("ip saddr {s}"));
    }
    if base.parse::<std::net::Ipv6Addr>().is_ok() {
        return Some(format!("ip6 saddr {s}"));
    }
    None
}

fn write_acl_redirect_rules(
    s: &mut String,
    acls: &[AclRule],
    tcp_ports: &Option<String>,
    redir_port: u16,
    use_fakedns: bool,
) {
    for acl in acls.iter().filter(|a| a.enabled) {
        let mode = acl.mode.as_str();
        if mode.is_empty() || mode == "default" {
            continue;
        }
        let ports_override = acl.tcp_redir_ports.as_deref().and_then(format_ports_expr);
        let eff_ports = ports_override.as_ref().or(tcp_ports.as_ref());
        for src in &acl.sources {
            let Some(m) = acl_source_match_expr(src) else { continue };
            match mode {
                "disable" | "direct" => {
                    let _ = writeln!(s, "    {m} return");
                }
                "global" => {
                    if let Some(p) = eff_ports {
                        if use_fakedns {
                            let _ = writeln!(s, "    {m} ip daddr 198.18.0.0/16 ip protocol tcp redirect to :{redir_port}");
                        }
                        let _ = writeln!(s, "    {m} ip protocol tcp tcp dport {p} redirect to :{redir_port}");
                    }
                    let _ = writeln!(s, "    {m} return");
                }
                "gfwlist" => {
                    if let Some(p) = eff_ports {
                        let _ = writeln!(s, "    {m} ip daddr @psw_proxy ip protocol tcp tcp dport {p} redirect to :{redir_port}");
                        let _ = writeln!(s, "    {m} ip daddr @psw_gfw ip protocol tcp tcp dport {p} redirect to :{redir_port}");
                    }
                    let _ = writeln!(s, "    {m} return");
                }
                "chn_whitelist" => {
                    if let Some(p) = eff_ports {
                        let _ = writeln!(s, "    {m} ip daddr @psw_proxy ip protocol tcp tcp dport {p} redirect to :{redir_port}");
                        let _ = writeln!(s, "    {m} ip daddr @psw_gfw ip protocol tcp tcp dport {p} redirect to :{redir_port}");
                        let _ = writeln!(s, "    {m} ip daddr @psw_chn return");
                        let _ = writeln!(s, "    {m} ip daddr @psw_chn_dyn return");
                        let _ = writeln!(s, "    {m} ip protocol tcp tcp dport {p} redirect to :{redir_port}");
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
) {
    let do_tcp = effective_tcp_way == TcpProxyWay::Tproxy;
    for acl in acls.iter().filter(|a| a.enabled) {
        let mode = acl.mode.as_str();
        if mode.is_empty() || mode == "default" {
            continue;
        }
        let tcp_p = acl.tcp_redir_ports.as_deref().and_then(format_ports_expr).or_else(|| tcp_ports.clone());
        let udp_p = acl.udp_redir_ports.as_deref().and_then(format_ports_expr).or_else(|| udp_ports.clone());
        for src in &acl.sources {
            let Some(m) = acl_source_match_expr(src) else { continue };
            match mode {
                "disable" | "direct" => {
                    let _ = writeln!(s, "    {m} return");
                }
                "global" => {
                    if use_fakedns {
                        if do_tcp {
                            let _ = writeln!(s, "    {m} ip daddr 198.18.0.0/16 ip protocol tcp meta mark set {TPROXY_MARK} tproxy ip to :{redir_port} accept");
                        }
                        let _ = writeln!(s, "    {m} ip daddr 198.18.0.0/16 ip protocol udp meta mark set {TPROXY_MARK} tproxy ip to :{redir_port} accept");
                    }
                    if do_tcp {
                        if let Some(ref p) = tcp_p {
                            let _ = writeln!(s, "    {m} ip protocol tcp tcp dport {p} meta mark set {TPROXY_MARK} tproxy ip to :{redir_port} accept");
                        }
                    }
                    if let Some(ref p) = udp_p {
                        let _ = writeln!(s, "    {m} ip protocol udp udp dport {p} meta mark set {TPROXY_MARK} tproxy ip to :{redir_port} accept");
                    }
                    let _ = writeln!(s, "    {m} return");
                }
                "gfwlist" => {
                    if do_tcp {
                        if let Some(ref p) = tcp_p {
                            let _ = writeln!(s, "    {m} ip daddr @psw_proxy ip protocol tcp tcp dport {p} meta mark set {TPROXY_MARK} tproxy ip to :{redir_port} accept");
                            let _ = writeln!(s, "    {m} ip daddr @psw_gfw ip protocol tcp tcp dport {p} meta mark set {TPROXY_MARK} tproxy ip to :{redir_port} accept");
                        }
                    }
                    if let Some(ref p) = udp_p {
                        let _ = writeln!(s, "    {m} ip daddr @psw_proxy ip protocol udp udp dport {p} meta mark set {TPROXY_MARK} tproxy ip to :{redir_port} accept");
                        let _ = writeln!(s, "    {m} ip daddr @psw_gfw ip protocol udp udp dport {p} meta mark set {TPROXY_MARK} tproxy ip to :{redir_port} accept");
                    }
                    let _ = writeln!(s, "    {m} return");
                }
                "chn_whitelist" => {
                    if do_tcp {
                        if let Some(ref p) = tcp_p {
                            let _ = writeln!(s, "    {m} ip daddr @psw_proxy ip protocol tcp tcp dport {p} meta mark set {TPROXY_MARK} tproxy ip to :{redir_port} accept");
                            let _ = writeln!(s, "    {m} ip daddr @psw_gfw ip protocol tcp tcp dport {p} meta mark set {TPROXY_MARK} tproxy ip to :{redir_port} accept");
                        }
                    }
                    if let Some(ref p) = udp_p {
                        let _ = writeln!(s, "    {m} ip daddr @psw_proxy ip protocol udp udp dport {p} meta mark set {TPROXY_MARK} tproxy ip to :{redir_port} accept");
                        let _ = writeln!(s, "    {m} ip daddr @psw_gfw ip protocol udp udp dport {p} meta mark set {TPROXY_MARK} tproxy ip to :{redir_port} accept");
                    }
                    let _ = writeln!(s, "    {m} ip daddr @psw_chn return");
                    let _ = writeln!(s, "    {m} ip daddr @psw_chn_dyn return");
                    if do_tcp {
                        if let Some(ref p) = tcp_p {
                            let _ = writeln!(s, "    {m} ip protocol tcp tcp dport {p} meta mark set {TPROXY_MARK} tproxy ip to :{redir_port} accept");
                        }
                    }
                    if let Some(ref p) = udp_p {
                        let _ = writeln!(s, "    {m} ip protocol udp udp dport {p} meta mark set {TPROXY_MARK} tproxy ip to :{redir_port} accept");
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
    write_set(&mut s, "psw_proxy", "ipv4_addr", true, &input.proxy_ipv4);
    write_set(&mut s, "psw_block", "ipv4_addr", true, &input.block_ipv4);

    // Dynamic sets populated by chinadns-ng / dnsmasq nftset (chinadns-ng >= 2024 requires interval+timeout flags)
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
        if proxy.use_block_list && !input.block_ipv4.is_empty() {
            let _ = writeln!(buf, "    ip daddr @psw_block drop");
        }
        if proxy.use_direct_list {
            let _ = writeln!(buf, "    ip daddr @psw_direct return");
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
                    let _ = writeln!(s, "    {m} return");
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
            write_acl_redirect_rules(&mut s, &input.acls, &tcp_ports_expr, input.redir_port, input.use_fakedns);
        }
        if let Some(ref p) = tcp_ports_expr {
            if input.use_fakedns {
                let _ = writeln!(s, "    ip daddr 198.18.0.0/16 ip protocol tcp redirect to :{}", input.redir_port);
            }
            if proxy.use_proxy_list {
                let _ = writeln!(s, "    ip daddr @psw_proxy ip protocol tcp tcp dport {p} redirect to :{}", input.redir_port);
            }
            if proxy.use_gfw_list {
                let _ = writeln!(s, "    ip daddr @psw_gfw ip protocol tcp tcp dport {p} redirect to :{}", input.redir_port);
                if fwd.ipv6_tproxy {
                    let _ = writeln!(s, "    ip6 daddr @psw_gfw6 ip6 nexthdr tcp tcp dport {p} redirect to :{}", input.redir_port);
                }
            }
            if chn_direct {
                let _ = writeln!(s, "    ip daddr @psw_chn return");
                let _ = writeln!(s, "    ip daddr @psw_chn_dyn return");
                let _ = writeln!(s, "    ip6 daddr @psw_chn6 return");
                let _ = writeln!(s, "    ip6 daddr @psw_chn_dyn6 return");
            } else if chn_proxy {
                let _ = writeln!(s, "    ip daddr @psw_chn ip protocol tcp tcp dport {p} redirect to :{}", input.redir_port);
            }
            if tcp_default_proxy {
                let _ = writeln!(s, "    ip protocol tcp tcp dport {p} redirect to :{}", input.redir_port);
                if fwd.ipv6_tproxy {
                    let _ = writeln!(s, "    ip6 nexthdr tcp tcp dport {p} redirect to :{}", input.redir_port);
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
            }
            if proxy.use_proxy_list {
                let _ = writeln!(s, "    ip daddr @psw_proxy ip protocol tcp tcp dport {p} redirect to :{}", input.redir_port);
            }
            if proxy.use_gfw_list {
                let _ = writeln!(s, "    ip daddr @psw_gfw ip protocol tcp tcp dport {p} redirect to :{}", input.redir_port);
                if fwd.ipv6_tproxy {
                    let _ = writeln!(s, "    ip6 daddr @psw_gfw6 ip6 nexthdr tcp tcp dport {p} redirect to :{}", input.redir_port);
                }
            }
            if chn_direct {
                let _ = writeln!(s, "    ip daddr @psw_chn return");
                let _ = writeln!(s, "    ip daddr @psw_chn_dyn return");
                let _ = writeln!(s, "    ip6 daddr @psw_chn6 return");
                let _ = writeln!(s, "    ip6 daddr @psw_chn_dyn6 return");
            } else if chn_proxy {
                let _ = writeln!(s, "    ip daddr @psw_chn ip protocol tcp tcp dport {p} redirect to :{}", input.redir_port);
            }
            if tcp_default_proxy {
                let _ = writeln!(s, "    ip protocol tcp tcp dport {p} redirect to :{}", input.redir_port);
                if fwd.ipv6_tproxy {
                    let _ = writeln!(s, "    ip6 nexthdr tcp tcp dport {p} redirect to :{}", input.redir_port);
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
                "    iif \"lo\" ip6 nexthdr tcp meta mark {TPROXY_MARK} tproxy ip6 to :{} accept",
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
            "    iif \"lo\" ip6 nexthdr udp meta mark {TPROXY_MARK} tproxy ip6 to :{} accept",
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
            );
        }

        if let Some(ref dp) = tcp_drop {
            if chn_direct {
                let _ = writeln!(s, "    ip daddr != @psw_chn tcp dport {dp} drop");
            }
        }
        if let Some(ref dp) = udp_drop {
            if chn_direct {
                let _ = writeln!(s, "    ip daddr != @psw_chn udp dport {dp} drop");
            }
        }

        // FakeIP capture
        if input.use_fakedns {
            if input.effective_tcp_way == TcpProxyWay::Tproxy {
                let _ = writeln!(
                    s,
                    "    ip daddr 198.18.0.0/16 ip protocol tcp meta mark set {TPROXY_MARK} tproxy ip to :{} accept",
                    input.redir_port
                );
            }
            let _ = writeln!(
                s,
                "    ip daddr 198.18.0.0/16 ip protocol udp meta mark set {TPROXY_MARK} tproxy ip to :{} accept",
                input.redir_port
            );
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
                }
                if proxy.use_gfw_list {
                    let _ = writeln!(
                        s,
                        "    ip daddr @psw_gfw ip protocol tcp tcp dport {p} meta mark set {TPROXY_MARK} tproxy ip to :{} accept",
                        input.redir_port
                    );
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
            }
            if proxy.use_gfw_list {
                let _ = writeln!(
                    s,
                    "    ip daddr @psw_gfw ip protocol udp udp dport {p} meta mark set {TPROXY_MARK} tproxy ip to :{} accept",
                    input.redir_port
                );
            }
        }

        // CN bypass / proxy
        if chn_direct {
            let _ = writeln!(s, "    ip daddr @psw_chn return");
            let _ = writeln!(s, "    ip daddr @psw_chn_dyn return");
            if fwd.ipv6_tproxy {
                let _ = writeln!(s, "    ip6 daddr @psw_chn6 return");
                let _ = writeln!(s, "    ip6 daddr @psw_chn_dyn6 return");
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
                        "    ip6 nexthdr tcp tcp dport {p} meta mark set {TPROXY_MARK} tproxy ip6 to :{} accept",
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
                        "    ip6 nexthdr udp udp dport {p} meta mark set {TPROXY_MARK} tproxy ip6 to :{} accept",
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
            }
            let _ = writeln!(s, "    ip daddr 198.18.0.0/16 ip protocol udp meta mark set {TPROXY_MARK} return");
        }
        if input.effective_tcp_way == TcpProxyWay::Tproxy {
            if let Some(ref p) = tcp_ports_expr {
                if proxy.use_proxy_list {
                    let _ = writeln!(s, "    ip daddr @psw_proxy ip protocol tcp tcp dport {p} meta mark set {TPROXY_MARK} return");
                }
                if proxy.use_gfw_list {
                    let _ = writeln!(s, "    ip daddr @psw_gfw ip protocol tcp tcp dport {p} meta mark set {TPROXY_MARK} return");
                }
            }
        }
        if let Some(ref p) = udp_ports_expr {
            if proxy.use_proxy_list {
                let _ = writeln!(s, "    ip daddr @psw_proxy ip protocol udp udp dport {p} meta mark set {TPROXY_MARK} return");
            }
            if proxy.use_gfw_list {
                let _ = writeln!(s, "    ip daddr @psw_gfw ip protocol udp udp dport {p} meta mark set {TPROXY_MARK} return");
            }
        }
        if chn_direct {
            let _ = writeln!(s, "    ip daddr @psw_chn return");
            let _ = writeln!(s, "    ip daddr @psw_chn_dyn return");
            if fwd.ipv6_tproxy {
                let _ = writeln!(s, "    ip6 daddr @psw_chn6 return");
                let _ = writeln!(s, "    ip6 daddr @psw_chn_dyn6 return");
            }
        }
        if input.effective_tcp_way == TcpProxyWay::Tproxy && tcp_default_proxy {
            if let Some(ref p) = tcp_ports_expr {
                let _ = writeln!(s, "    ip protocol tcp tcp dport {p} meta mark set {TPROXY_MARK} return");
                if fwd.ipv6_tproxy {
                    let _ = writeln!(s, "    ip6 nexthdr tcp tcp dport {p} meta mark set {TPROXY_MARK} return");
                }
            }
        }
        if udp_default_proxy {
            if let Some(ref p) = udp_ports_expr {
                let _ = writeln!(s, "    ip protocol udp udp dport {p} meta mark set {TPROXY_MARK} return");
                if fwd.ipv6_tproxy {
                    let _ = writeln!(s, "    ip6 nexthdr udp udp dport {p} meta mark set {TPROXY_MARK} return");
                }
            }
        }
    }
    let _ = writeln!(s, "  }}");

    let _ = writeln!(s, "}}");
    s
}

/// Apply rendered nftables script atomically via `nft -f` and install TProxy policy routing.
pub fn apply_nft(script_path: &Path, ipv6_tproxy: bool) -> Result<(), NetError> {
    let out = Command::new("nft")
        .args(["-f", &script_path.display().to_string()])
        .output()?;
    if !out.status.success() {
        return Err(NetError::CommandFailed {
            cmd: format!("nft -f {}", script_path.display()),
            stderr: String::from_utf8_lossy(&out.stderr).trim().to_string(),
        });
    }

    // Install IPv4 TProxy policy route (idempotent)
    let _ = Command::new("ip")
        .args(["rule", "del", "fwmark", TPROXY_MARK, "lookup", ROUTE_TABLE])
        .status();
    let r = Command::new("ip")
        .args(["rule", "add", "fwmark", TPROXY_MARK, "lookup", ROUTE_TABLE])
        .output()?;
    if !r.status.success() {
        return Err(NetError::CommandFailed {
            cmd: "ip rule add fwmark".into(),
            stderr: String::from_utf8_lossy(&r.stderr).trim().to_string(),
        });
    }
    let rt = Command::new("ip")
        .args(["route", "replace", "local", "0.0.0.0/0", "dev", "lo", "table", ROUTE_TABLE])
        .output()?;
    if !rt.status.success() {
        return Err(NetError::CommandFailed {
            cmd: "ip route replace local".into(),
            stderr: String::from_utf8_lossy(&rt.stderr).trim().to_string(),
        });
    }

    if ipv6_tproxy {
        let _ = Command::new("ip")
            .args(["-6", "rule", "del", "fwmark", TPROXY_MARK, "lookup", ROUTE_TABLE])
            .status();
        let _ = Command::new("ip")
            .args(["-6", "rule", "add", "fwmark", TPROXY_MARK, "lookup", ROUTE_TABLE])
            .status();
        let _ = Command::new("ip")
            .args(["-6", "route", "replace", "local", "::/0", "dev", "lo", "table", ROUTE_TABLE])
            .status();
    }
    Ok(())
}

/// Tear down `inet passwall_rs` table and policy routes cleanly.
pub fn teardown_nft() {
    let _ = Command::new("nft")
        .args(["delete", "table", "inet", NFT_TABLE])
        .status();
    let _ = Command::new("ip")
        .args(["rule", "del", "fwmark", TPROXY_MARK, "lookup", ROUTE_TABLE])
        .status();
    let _ = Command::new("ip")
        .args(["route", "flush", "table", ROUTE_TABLE])
        .status();
    let _ = Command::new("ip")
        .args(["-6", "rule", "del", "fwmark", TPROXY_MARK, "lookup", ROUTE_TABLE])
        .status();
    let _ = Command::new("ip")
        .args(["-6", "route", "flush", "table", ROUTE_TABLE])
        .status();
}

pub fn load_ip_list_file(path: &Path, ipv6: bool) -> Vec<String> {
    let Ok(text) = fs::read_to_string(path) else {
        return Vec::new();
    };
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .filter(|l| {
            let base = l.split('/').next().unwrap_or("");
            match base.parse::<IpAddr>() {
                Ok(IpAddr::V4(_)) => !ipv6,
                Ok(IpAddr::V6(_)) => ipv6,
                Err(_) => false,
            }
        })
        .map(str::to_string)
        .collect()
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
