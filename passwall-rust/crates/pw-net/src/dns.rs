use crate::nft::NFT_TABLE;
use pw_model::GlobalConfig;
use std::fmt::Write as _;
use std::fs;
use std::net::IpAddr;
use std::path::Path;

/// Detect local ISP/WAN DNS from OpenWrt resolv.conf.auto, falling back to config direct_dns.
pub fn detect_local_dns(cfg: &GlobalConfig) -> String {
    if !cfg.dns.direct_mode.is_empty() && !cfg.dns.direct_dns.is_empty() {
        return cfg.dns.direct_dns.clone();
    }
    for candidate in [
        "/tmp/resolv.conf.d/resolv.conf.auto",
        "/tmp/resolv.conf.auto",
    ] {
        if let Ok(text) = fs::read_to_string(candidate) {
            for line in text.lines() {
                if let Some(ip) = line.trim().strip_prefix("nameserver ") {
                    let ip = ip.trim();
                    if let Ok(IpAddr::V4(v4)) = ip.parse::<IpAddr>() {
                        if !v4.is_loopback() {
                            return v4.to_string();
                        }
                    }
                }
            }
        }
    }
    if cfg.dns.direct_dns.is_empty() {
        "223.5.5.5".into()
    } else {
        cfg.dns.direct_dns.clone()
    }
}

/// Render chinadns-ng config file compatible with OpenWrt chinadns-ng >= 2024.04.
pub fn render_chinadns_config(
    cfg: &GlobalConfig,
    listen_port: u16,
    direct_dns: &str,
    trust_dns_port: u16,
    rules_dir: &Path,
) -> String {
    let mut s = String::new();
    let _ = writeln!(s, "bind-addr 127.0.0.1");
    let _ = writeln!(s, "bind-port {listen_port}");
    let _ = writeln!(s, "china-dns {}", normalize_dns_addr(direct_dns));
    let _ = writeln!(s, "trust-dns 127.0.0.1#{trust_dns_port}");
    let _ = writeln!(s, "reuse-port");
    let _ = writeln!(s, "cache 4096");
    let _ = writeln!(s, "cache-stale 3600");
    let _ = writeln!(s, "verdict-cache 4096");
    let _ = writeln!(s, "hosts");

    // chinadns-ng nftset syntax: family@table@set (e.g. inet@passwall_rs@psw_chn)
    let _ = writeln!(s, "ipset-name4 inet@{NFT_TABLE}@psw_chn");
    let _ = writeln!(s, "ipset-name6 inet@{NFT_TABLE}@psw_chn6");

    if cfg.proxy.use_gfw_list {
        if let Some(p) = find_rule_file(rules_dir, "gfwlist") {
            let _ = writeln!(s, "gfwlist-file {}", p.display());
        }
    }
    if cfg.proxy.chn_list == "direct" {
        if let Some(p) = find_rule_file(rules_dir, "chnlist") {
            let _ = writeln!(s, "chnlist-file {}", p.display());
        }
    }

    let _ = writeln!(s, "add-tagchn-ip inet@{NFT_TABLE}@psw_chn_dyn");
    let _ = writeln!(s, "add-taggfw-ip inet@{NFT_TABLE}@psw_gfw,inet@{NFT_TABLE}@psw_gfw6");
    if cfg.dns.filter_proxy_ipv6 {
        let _ = writeln!(s, "no-ipv6 tag:gfw");
    }
    match cfg.dns.chinadns_default_tag.as_str() {
        "gfw" => {
            let _ = writeln!(s, "default-tag gfw");
        }
        "chn" => {
            let _ = writeln!(s, "default-tag chn");
        }
        "none_noip" => {
            let _ = writeln!(s, "default-tag none");
            let _ = writeln!(s, "noip-as-chnip");
        }
        _ => {
            let _ = writeln!(s, "default-tag none");
        }
    }
    s
}

/// Render dedicated dnsmasq instance config forwarding to chinadns-ng or core DNS port.
pub fn render_dnsmasq_config(
    listen_port: u16,
    upstream_port: u16,
    conf_dir: &Path,
    pid_file: &Path,
) -> String {
    let mut s = String::new();
    let _ = writeln!(s, "port={listen_port}");
    let _ = writeln!(s, "no-resolv");
    let _ = writeln!(s, "no-poll");
    let _ = writeln!(s, "cache-size=1024");
    let _ = writeln!(s, "server=127.0.0.1#{upstream_port}");
    let _ = writeln!(s, "conf-dir={}", conf_dir.display());
    let _ = writeln!(s, "pid-file={}", pid_file.display());
    s
}

/// Find a rule list file in `/etc/passwall-rust/rules`, falling back to `/usr/share/passwall/rules` or `/etc/passwall/rules`.
pub fn find_rule_file(rules_dir: &Path, name: &str) -> Option<std::path::PathBuf> {
    for dir in [
        rules_dir,
        Path::new("/etc/passwall/rules"),
        Path::new("/usr/share/passwall/rules"),
    ] {
        let p = dir.join(name);
        if p.exists() && fs::metadata(&p).is_ok_and(|m| m.len() > 0) {
            return Some(p);
        }
    }
    None
}

fn normalize_dns_addr(addr: &str) -> String {
    let a = addr.trim();
    if a.contains('#') {
        a.to_string()
    } else if let Some((h, p)) = a.rsplit_once(':') {
        format!("{h}#{p}")
    } else {
        format!("{a}#53")
    }
}
