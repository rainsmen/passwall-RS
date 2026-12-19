use crate::nft::NFT_TABLE;
use pw_model::{GlobalConfig, format_dns_hash};
use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Debug, Clone, Default)]
pub struct PreparedDomainFiles {
    pub gfwlist_file: Option<PathBuf>,
    pub chnlist_file: Option<PathBuf>,
    pub direct_host_file: Option<PathBuf>,
    pub proxy_host_file: Option<PathBuf>,
    pub conflicts: Vec<String>,
}

/// Detect local ISP/WAN DNS from OpenWrt resolv.conf.auto when `direct_dns` is empty/`auto`
/// or `direct_mode == "auto"`; otherwise honor the user-configured `direct_dns`.
pub fn detect_local_dns(cfg: &GlobalConfig) -> String {
    let dm = cfg.dns.direct_mode.trim();
    let dd = cfg.dns.direct_dns.trim();
    if !dd.is_empty() && !dd.eq_ignore_ascii_case("auto") && !dm.eq_ignore_ascii_case("auto") {
        return dd.to_string();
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
    if dd.is_empty() || dd.eq_ignore_ascii_case("auto") {
        "223.5.5.5".into()
    } else {
        dd.to_string()
    }
}

fn sanitize_domain(raw: &str) -> Option<String> {
    let mut h = raw.trim();
    if h.is_empty() || h.starts_with('#') || h.starts_with("//") {
        return None;
    }
    if let Some(rest) = h.strip_prefix("domain:") {
        h = rest;
    } else if let Some(rest) = h.strip_prefix("full:") {
        h = rest;
    }
    let h = h.trim_start_matches('.').trim_end_matches('.');
    if h.is_empty()
        || h.contains('/')
        || h.contains(' ')
        || h.contains(':')
        || h.parse::<IpAddr>().is_ok()
    {
        return None;
    }
    Some(h.to_ascii_lowercase())
}

fn read_clean_domains(p: &Path) -> Vec<String> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for line in fs::read_to_string(p).unwrap_or_default().lines() {
        if let Some(d) = sanitize_domain(line) {
            if seen.insert(d.clone()) {
                out.push(d);
            }
        }
    }
    out
}

/// Prepare strictly separated runtime domain files so manual direct/proxy rules never
/// collide with regional presets (e.g. `direct_host` is NEVER merged into `chnlist` where
/// return-to-China mode would proxy it, and `proxy_host` stays active even when GFWList is off).
/// Also writes `block_host.conf` into `dnsmasq_conf_dir` and reports direct/proxy overlaps.
pub fn prepare_domain_rule_files(
    cfg: &GlobalConfig,
    rules_dir: &Path,
    run_dir: &Path,
    dnsmasq_conf_dir: &Path,
) -> PreparedDomainFiles {
    let _ = fs::create_dir_all(run_dir);
    let _ = fs::create_dir_all(dnsmasq_conf_dir);
    let mut res = PreparedDomainFiles::default();

    // 1. Regional GFWList (strictly controlled by `use_gfw_list`)
    if cfg.proxy.use_gfw_list {
        if let Some(p) = find_rule_file(rules_dir, "gfwlist") {
            let lines = read_clean_domains(&p);
            if !lines.is_empty() {
                let out = run_dir.join("regional_gfwlist.txt");
                if fs::write(&out, lines.join("\n") + "\n").is_ok() {
                    res.gfwlist_file = Some(out);
                }
            }
        }
    }

    // 2. Regional ChinaList (used in both `direct` bypass and `proxy` return-to-China modes)
    if matches!(cfg.proxy.chn_list.as_str(), "direct" | "proxy") {
        if let Some(p) = find_rule_file(rules_dir, "chnlist") {
            let lines = read_clean_domains(&p);
            if !lines.is_empty() {
                let out = run_dir.join("regional_chnlist.txt");
                if fs::write(&out, lines.join("\n") + "\n").is_ok() {
                    res.chnlist_file = Some(out);
                }
            }
        }
    }

    // 3. Manual direct_host (independent of chn_list preset)
    let mut direct_set = BTreeSet::new();
    if cfg.proxy.use_direct_list {
        if let Some(p) = find_rule_file(rules_dir, "direct_host") {
            let lines = read_clean_domains(&p);
            for d in &lines {
                direct_set.insert(d.clone());
            }
            if !lines.is_empty() {
                let out = run_dir.join("manual_direct_host.txt");
                if fs::write(&out, lines.join("\n") + "\n").is_ok() {
                    res.direct_host_file = Some(out);
                }
            }
        }
    }

    // 4. Manual proxy_host (independent of use_gfw_list; direct_host wins on conflict)
    if cfg.proxy.use_proxy_list {
        if let Some(p) = find_rule_file(rules_dir, "proxy_host") {
            let mut filtered = Vec::new();
            for d in read_clean_domains(&p) {
                if direct_set.contains(&d) {
                    res.conflicts.push(format!(
                        "domain '{d}' appears in both direct_host and proxy_host; direct_host takes precedence"
                    ));
                } else {
                    filtered.push(d);
                }
            }
            if !filtered.is_empty() {
                let out = run_dir.join("manual_proxy_host.txt");
                if fs::write(&out, filtered.join("\n") + "\n").is_ok() {
                    res.proxy_host_file = Some(out);
                }
            }
        }
    }

    // 5. block_host -> dnsmasq NXDOMAIN/zero-address block rules
    let block_conf = dnsmasq_conf_dir.join("block_host.conf");
    let _ = fs::remove_file(&block_conf);
    if cfg.proxy.use_block_list {
        if let Some(p) = find_rule_file(rules_dir, "block_host") {
            let mut conf = String::new();
            for host in read_clean_domains(&p) {
                let _ = writeln!(conf, "address=/{host}/");
            }
            if !conf.is_empty() {
                let _ = fs::write(&block_conf, conf);
            }
        }
    }

    res
}

/// Render chinadns-ng config file compatible with OpenWrt chinadns-ng >= 2024.04.
pub fn render_chinadns_config(
    cfg: &GlobalConfig,
    listen_port: u16,
    direct_dns: &str,
    trust_dns_port: u16,
    rules_dir: &Path,
    gfwlist_override: Option<&Path>,
    chnlist_override: Option<&Path>,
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

    if let Some(p) = gfwlist_override {
        let _ = writeln!(s, "gfwlist-file {}", p.display());
    } else if cfg.proxy.use_gfw_list {
        if let Some(p) = find_rule_file(rules_dir, "gfwlist") {
            let _ = writeln!(s, "gfwlist-file {}", p.display());
        }
    }
    if let Some(p) = chnlist_override {
        let _ = writeln!(s, "chnlist-file {}", p.display());
    } else if matches!(cfg.proxy.chn_list.as_str(), "direct" | "proxy") {
        if let Some(p) = find_rule_file(rules_dir, "chnlist") {
            let _ = writeln!(s, "chnlist-file {}", p.display());
        }
    }

    let _ = writeln!(s, "add-tagchn-ip inet@{NFT_TABLE}@psw_chn_dyn,inet@{NFT_TABLE}@psw_chn_dyn6");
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

/// Write dnsmasq bypass rules so proxy server hostnames always resolve via direct ISP DNS
/// (preventing chinadns-ng FakeDNS / no-ipv6 from breaking IPv6-only proxy nodes).
pub fn write_vps_dns_bypass(dnsmasq_conf_dir: &Path, hosts: &[String], direct_dns: &str) {
    let _ = fs::create_dir_all(dnsmasq_conf_dir);
    let path = dnsmasq_conf_dir.join("vps_hosts.conf");
    let _ = fs::remove_file(&path);
    let dns_target = normalize_dns_addr(direct_dns);
    let mut conf = String::new();
    let mut seen = BTreeSet::new();
    for h in hosts {
        let host = h.trim().trim_end_matches('.');
        if host.is_empty() || host.parse::<IpAddr>().is_ok() || host.contains('/') || host.contains(' ') {
            continue;
        }
        if seen.insert(host.to_ascii_lowercase()) {
            let _ = writeln!(conf, "server=/{host}/{dns_target}");
        }
    }
    if !conf.is_empty() {
        let _ = fs::write(&path, conf);
    }
}

/// Write dnsmasq rules for manual `direct_host` and `proxy_host` into dedicated dynamic nft sets
/// (`@psw_direct_dyn`/`@psw_direct_dyn6` and `@psw_proxy_dyn`/`@psw_proxy_dyn6`) so they work
/// identically across all presets (including return-to-China and GFWList-disabled).
pub fn write_dnsmasq_manual_shunt_rules(
    cfg: &GlobalConfig,
    dnsmasq_conf_dir: &Path,
    direct_dns: &str,
    trust_dns_port: u16,
    direct_host_file: Option<&Path>,
    proxy_host_file: Option<&Path>,
    emit_nftset: bool,
) -> std::io::Result<(usize, usize)> {
    fs::create_dir_all(dnsmasq_conf_dir)?;
    let direct_conf = dnsmasq_conf_dir.join("shunt_direct.conf");
    let proxy_conf = dnsmasq_conf_dir.join("shunt_proxy.conf");
    let _ = fs::remove_file(&direct_conf);
    let _ = fs::remove_file(&proxy_conf);

    let direct_target = normalize_dns_addr(direct_dns);
    let trust_target = format!("127.0.0.1#{trust_dns_port}");
    let mut direct_count = 0usize;
    let mut proxy_count = 0usize;

    if let Some(path) = direct_host_file {
        if let Ok(text) = fs::read_to_string(path) {
            let mut out = String::new();
            let mut seen = BTreeSet::new();
            for line in text.lines() {
                if let Some(d) = sanitize_domain(line) {
                    if seen.insert(d.clone()) {
                        let _ = writeln!(out, "server=/{d}/{direct_target}");
                        if emit_nftset {
                            let _ = writeln!(
                                out,
                                "nftset=/{d}/4#inet#{NFT_TABLE}#psw_direct_dyn,6#inet#{NFT_TABLE}#psw_direct_dyn6"
                            );
                        }
                        direct_count += 1;
                    }
                }
            }
            if !out.is_empty() {
                fs::write(&direct_conf, out)?;
            }
        }
    }

    if let Some(path) = proxy_host_file {
        if let Ok(text) = fs::read_to_string(path) {
            let mut out = String::new();
            let mut seen = BTreeSet::new();
            for line in text.lines() {
                if let Some(d) = sanitize_domain(line) {
                    if seen.insert(d.clone()) {
                        let _ = writeln!(out, "server=/{d}/{trust_target}");
                        if emit_nftset {
                            if cfg.dns.filter_proxy_ipv6 {
                                let _ = writeln!(out, "nftset=/{d}/4#inet#{NFT_TABLE}#psw_proxy_dyn");
                            } else {
                                let _ = writeln!(
                                    out,
                                    "nftset=/{d}/4#inet#{NFT_TABLE}#psw_proxy_dyn,6#inet#{NFT_TABLE}#psw_proxy_dyn6"
                                );
                            }
                        }
                        proxy_count += 1;
                    }
                }
            }
            if !out.is_empty() {
                fs::write(&proxy_conf, out)?;
            }
        }
    }

    Ok((direct_count, proxy_count))
}

/// Write dnsmasq regional domain shunting rules (`server=` + `nftset=`) for `DnsShunt::Dnsmasq` mode
/// so dynamic nft sets (`@psw_gfw`, `@psw_gfw6`, `@psw_chn_dyn`, `@psw_chn_dyn6`) are actively
/// populated without requiring `chinadns-ng`.
pub fn write_dnsmasq_shunt_rules(
    cfg: &GlobalConfig,
    dnsmasq_conf_dir: &Path,
    direct_dns: &str,
    trust_dns_port: u16,
    gfwlist_file: Option<&Path>,
    chnlist_file: Option<&Path>,
) -> std::io::Result<(usize, usize)> {
    fs::create_dir_all(dnsmasq_conf_dir)?;
    let gfw_conf = dnsmasq_conf_dir.join("shunt_gfw.conf");
    let chn_conf = dnsmasq_conf_dir.join("shunt_chn.conf");
    let _ = fs::remove_file(&gfw_conf);
    let _ = fs::remove_file(&chn_conf);

    let direct_target = normalize_dns_addr(direct_dns);
    let trust_target = format!("127.0.0.1#{trust_dns_port}");
    let mut gfw_count = 0usize;
    let mut chn_count = 0usize;

    if let Some(path) = gfwlist_file {
        if let Ok(text) = fs::read_to_string(path) {
            let mut out = String::new();
            let mut seen = BTreeSet::new();
            for line in text.lines() {
                if let Some(d) = sanitize_domain(line) {
                    if seen.insert(d.clone()) {
                        let _ = writeln!(out, "server=/{d}/{trust_target}");
                        if cfg.dns.filter_proxy_ipv6 {
                            let _ = writeln!(out, "nftset=/{d}/4#inet#{NFT_TABLE}#psw_gfw");
                        } else {
                            let _ = writeln!(
                                out,
                                "nftset=/{d}/4#inet#{NFT_TABLE}#psw_gfw,6#inet#{NFT_TABLE}#psw_gfw6"
                            );
                        }
                        gfw_count += 1;
                    }
                }
            }
            if !out.is_empty() {
                fs::write(&gfw_conf, out)?;
            }
        }
    }

    if let Some(path) = chnlist_file {
        if let Ok(text) = fs::read_to_string(path) {
            let mut out = String::new();
            let mut seen = BTreeSet::new();
            for line in text.lines() {
                if let Some(d) = sanitize_domain(line) {
                    if seen.insert(d.clone()) {
                        let _ = writeln!(out, "server=/{d}/{direct_target}");
                        let _ = writeln!(
                            out,
                            "nftset=/{d}/4#inet#{NFT_TABLE}#psw_chn_dyn,6#inet#{NFT_TABLE}#psw_chn_dyn6"
                        );
                        chn_count += 1;
                    }
                }
            }
            if !out.is_empty() {
                fs::write(&chn_conf, out)?;
            }
        }
    }

    Ok((gfw_count, chn_count))
}

/// Probe whether the target system's `dnsmasq` binary has compiled-in `nftset` support.
pub fn dnsmasq_supports_nftset(dnsmasq_bin: &Path) -> bool {
    let Ok(out) = Command::new(dnsmasq_bin).arg("--version").output() else {
        return false;
    };
    let text = format!(
        "{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    for line in text.lines() {
        if line.contains("Compile time options") || line.contains("nftset") {
            let tokens: Vec<&str> = line.split_whitespace().collect();
            if tokens.iter().any(|t| *t == "nftset") {
                return true;
            }
            if tokens.iter().any(|t| *t == "no-nftset") {
                return false;
            }
        }
    }
    false
}

/// Pre-validate a candidate `dnsmasq.conf` (and all included `conf-dir` files) using the
/// actual system `dnsmasq --test` binary before taking down any running service.
pub fn validate_dnsmasq_config(dnsmasq_bin: &Path, conf_path: &Path) -> Result<(), String> {
    let out = Command::new(dnsmasq_bin)
        .args(["--test", "-C", &conf_path.display().to_string()])
        .output()
        .map_err(|e| format!("failed to invoke {} --test: {e}", dnsmasq_bin.display()))?;
    if !out.status.success() {
        let detail = String::from_utf8_lossy(&out.stderr).trim().to_string();
        let detail = if detail.is_empty() {
            String::from_utf8_lossy(&out.stdout).trim().to_string()
        } else {
            detail
        };
        if detail.to_ascii_lowercase().contains("nftset")
            || detail.to_ascii_lowercase().contains("bad option")
        {
            return Err(format!(
                "dnsmasq config validation failed ({detail}). Your dnsmasq build may lack `nftset` support; install `dnsmasq-full` or switch DNS shunt to `chinadns-ng`."
            ));
        }
        return Err(format!("dnsmasq config validation failed: {detail}"));
    }
    Ok(())
}

/// Render dedicated dnsmasq instance config forwarding to chinadns-ng or core DNS port.
pub fn render_dnsmasq_config(
    listen_port: u16,
    upstream_port: u16,
    conf_dir: &Path,
    pid_file: &Path,
) -> String {
    render_dnsmasq_config_with_upstream(
        listen_port,
        &format!("127.0.0.1#{upstream_port}"),
        conf_dir,
        pid_file,
    )
}

/// Render dedicated dnsmasq instance config with an explicit default upstream (`ip#port`).
pub fn render_dnsmasq_config_with_upstream(
    listen_port: u16,
    default_upstream: &str,
    conf_dir: &Path,
    pid_file: &Path,
) -> String {
    let mut s = String::new();
    let _ = writeln!(s, "port={listen_port}");
    let _ = writeln!(s, "no-resolv");
    let _ = writeln!(s, "no-poll");
    let _ = writeln!(s, "cache-size=1024");
    let _ = writeln!(s, "server={}", normalize_dns_addr(default_upstream));
    let _ = writeln!(s, "conf-dir={}", conf_dir.display());
    let _ = writeln!(s, "pid-file={}", pid_file.display());
    s
}

/// Find a rule list file in `/etc/passwall-rust/rules`, falling back to `/usr/share/passwall/rules` or `/etc/passwall/rules`.
pub fn find_rule_file(rules_dir: &Path, name: &str) -> Option<PathBuf> {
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

/// Safely format IPv4, bare IPv6 (`2001:db8::53`), bracketed IPv6 (`[2001:db8::53]:5353`),
/// hash-port (`2001:db8::53#5353`), or hostname into `host#port`.
pub fn normalize_dns_addr(addr: &str) -> String {
    format_dns_hash(addr, 53).unwrap_or_else(|_| {
        let a = addr.trim();
        if a.contains('#') {
            a.to_string()
        } else {
            format!("{a}#53")
        }
    })
}
