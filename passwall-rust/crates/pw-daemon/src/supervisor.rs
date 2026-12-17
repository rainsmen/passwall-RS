use pw_core::{CoreRunRequest, adapter_for};
use pw_model::{CoreType, DnsMode, DnsShunt, Protocol, Store, StoreSnapshot, TcpProxyWay};
use pw_net::conflict::{ConflictReport, detect_conflicts};
use pw_net::dns::{
    detect_local_dns, find_rule_file, prepare_merged_domain_files, render_chinadns_config,
    render_dnsmasq_config, write_vps_dns_bypass,
};
use pw_net::nft::{
    NftRenderInput, apply_nft, load_ip_list_file, render_nft_script, resolve_hosts_to_ips,
    teardown_nft,
};
use pw_sub::rules::ensure_geo_srs;
use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ManagedProcInfo {
    pub name: String,
    pub pid: u32,
    pub rss_kb: u64,
    pub restarts: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceStatus {
    pub version: String,
    pub running: bool,
    pub active_node: Option<String>,
    pub active_core: Option<String>,
    pub reload_ms: Option<u64>,
    pub daemon_pid: u32,
    pub daemon_rss_kb: u64,
    pub processes: Vec<ManagedProcInfo>,
    pub conflicts: ConflictReport,
    pub last_error: Option<String>,
}

struct ManagedProc {
    name: String,
    bin: PathBuf,
    args: Vec<String>,
    log_path: Option<PathBuf>,
    child: Child,
    restarts: u32,
}

pub struct Supervisor {
    pub store: Store,
    running: bool,
    active_node: Option<String>,
    active_core: Option<String>,
    reload_ms: Option<u64>,
    last_error: Option<String>,
    procs: Vec<ManagedProc>,
    log_file: PathBuf,
}

impl Supervisor {
    pub fn new(store: Store) -> Self {
        let log_file = store
            .load_config()
            .map(|c| PathBuf::from(c.logging.log_file))
            .unwrap_or_else(|_| PathBuf::from("/tmp/log/passwall-rs.log"));
        Self {
            store,
            running: false,
            active_node: None,
            active_core: None,
            reload_ms: None,
            last_error: None,
            procs: Vec::new(),
            log_file,
        }
    }

    pub fn append_log(&self, msg: &str) {
        if let Some(p) = self.log_file.parent() {
            let _ = fs::create_dir_all(p);
        }
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        if let Ok(mut f) = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.log_file)
        {
            let _ = writeln!(f, "[{ts}] {msg}");
        }
    }

    pub fn read_logs(&self, max_lines: usize) -> String {
        let Ok(text) = fs::read_to_string(&self.log_file) else {
            return String::new();
        };
        let lines: Vec<&str> = text.lines().collect();
        let start = lines.len().saturating_sub(max_lines);
        lines[start..].join("\n")
    }

    pub fn clear_logs(&self) {
        let _ = fs::write(&self.log_file, "");
    }

    pub fn status(&self) -> ServiceStatus {
        let daemon_pid = std::process::id();
        let processes = self
            .procs
            .iter()
            .map(|p| ManagedProcInfo {
                name: p.name.clone(),
                pid: p.child.id(),
                rss_kb: read_proc_rss_kb(p.child.id()),
                restarts: p.restarts,
            })
            .collect();
        ServiceStatus {
            version: env!("CARGO_PKG_VERSION").into(),
            running: self.running,
            active_node: self.active_node.clone(),
            active_core: self.active_core.clone(),
            reload_ms: self.reload_ms,
            daemon_pid,
            daemon_rss_kb: read_proc_rss_kb(daemon_pid),
            processes,
            conflicts: detect_conflicts(),
            last_error: self.last_error.clone(),
        }
    }

    pub fn stop(&mut self) {
        self.append_log("Stopping passwall-rs services...");
        for mut proc in self.procs.drain(..) {
            let _ = proc.child.kill();
            let _ = proc.child.wait();
        }
        teardown_nft();
        self.running = false;
        self.active_node = None;
        self.active_core = None;
        self.append_log("Stopped passwall-rs cleanly.");
    }

    pub fn start(&mut self) -> Result<ServiceStatus, String> {
        let t0 = Instant::now();
        self.stop();
        self.last_error = None;

        // 1. Conflict check (Q13-A: refuse with clear actionable error, never kill other services).
        let conflicts = detect_conflicts();
        if conflicts.has_conflict {
            let msg = conflicts.conflicts.join(" | ");
            self.last_error = Some(msg.clone());
            self.append_log(&format!("Refusing to start due to conflict: {msg}"));
            return Err(msg);
        }

        let snap = self
            .store
            .load_snapshot()
            .map_err(|e| format!("load config failed: {e}"))?;
        self.log_file = PathBuf::from(&snap.config.logging.log_file);

        let node_id = snap
            .config
            .node
            .clone()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "No active proxy node configured".to_string())?;
        let node = snap
            .find_node(&node_id)
            .cloned()
            .ok_or_else(|| format!("Configured node '{node_id}' not found"))?;

        let run_dir = PathBuf::from(&snap.config.runtime.run_dir);
        let cache_dir = PathBuf::from(&snap.config.runtime.cache_dir);
        let srs_dir = cache_dir.join("singbox_srss");
        let dnsmasq_conf_dir = run_dir.join("dnsmasq.d");
        fs::create_dir_all(&run_dir).map_err(|e| e.to_string())?;
        fs::create_dir_all(&cache_dir).map_err(|e| e.to_string())?;
        fs::create_dir_all(&dnsmasq_conf_dir).map_err(|e| e.to_string())?;

        let adapter = adapter_for(node.core_type);
        let core_bin = adapter.binary_path(&snap.config.apps);
        if !core_bin.exists() {
            let err = format!("Core binary not found: {}", core_bin.display());
            self.last_error = Some(err.clone());
            return Err(err);
        }

        let desired_way = snap.config.forwarding.tcp_proxy_way;
        let use_ipt2socks_fallback =
            desired_way == TcpProxyWay::Redirect && !adapter.supports_redirect();
        let effective_tcp_way = desired_way;
        if use_ipt2socks_fallback {
            self.append_log("Note: Tachyon native transparent proxy uses TProxy; Redirect mode will bridge via local SOCKS + ipt2socks.");
        }

        let local_dns = detect_local_dns(&snap.config);
        let (direct_dns_host, direct_dns_port) = split_host_port(&local_dns, 53);
        let (remote_dns_host, remote_dns_port) = split_host_port(&snap.config.dns.remote_dns, 53);

        let core_embedded_dns = matches!(
            (node.core_type, snap.config.dns.mode),
            (CoreType::Tachyon, DnsMode::Tachyon)
                | (CoreType::SingBox, DnsMode::SingBox)
                | (CoreType::Xray, DnsMode::Xray)
        ) || node.protocol == Protocol::Shunt;

        let dns_listen_port = snap.config.forwarding.dns_listen_port;
        let redir_port = snap.config.forwarding.redir_port;
        let use_fakedns = snap.config.dns.remote_fakedns
            || (node.protocol == Protocol::Shunt && node.shunt.as_ref().is_some_and(|s| s.fakedns));

        let core_req = CoreRunRequest {
            flag: "global".into(),
            node_id: Some(node.id.clone()),
            redir_port: if use_ipt2socks_fallback { None } else { Some(redir_port) },
            tcp_proxy_way: effective_tcp_way,
            local_socks_address: Some(if snap.config.node_socks_bind_local {
                "127.0.0.1".into()
            } else {
                "0.0.0.0".into()
            }),
            local_socks_port: Some(snap.config.node_socks_port),
            dns_listen_port: if core_embedded_dns && !use_ipt2socks_fallback {
                Some(dns_listen_port)
            } else {
                None
            },
            direct_dns_udp: if snap.config.dns.direct_mode != "tcp" {
                Some((direct_dns_host.clone(), direct_dns_port))
            } else {
                None
            },
            direct_dns_tcp: if snap.config.dns.direct_mode == "tcp" {
                Some((direct_dns_host.clone(), direct_dns_port))
            } else {
                None
            },
            direct_dns_strategy: "UseIP".into(),
            remote_dns_protocol: Some(snap.config.dns.remote_protocol),
            remote_dns_server: Some((remote_dns_host.clone(), remote_dns_port)),
            remote_dns_doh: Some(snap.config.dns.remote_dns_doh.clone()),
            remote_dns_client_ip: snap.config.dns.remote_dns_client_ip.clone(),
            remote_dns_strategy: if snap.config.dns.filter_proxy_ipv6 {
                "UseIPv4".into()
            } else {
                "UseIP".into()
            },
            remote_dns_fake: snap.config.dns.remote_fakedns,
            remote_rewrite_ttl: snap.config.dns.remote_rewrite_ttl,
            dns_cache: snap.config.dns.cache,
            log_enabled: snap.config.logging.log_node,
            log_level: snap.config.logging.loglevel.clone(),
            log_file: run_dir.join("core.log").display().to_string(),
            srs_cache_dir: srs_dir.display().to_string(),
            db_cache_dir: cache_dir.display().to_string(),
            ..Default::default()
        };

        let generated = adapter
            .generate_config(&core_req, &snap)
            .map_err(|e| format!("generate core config failed: {e}"))?;

        // Convert required geoip/geosite tags to .srs via geoview
        if !generated.required_geosite_tags.is_empty() || !generated.required_geoip_tags.is_empty() {
            ensure_geo_srs(
                &snap.config.apps,
                &snap.config.rules,
                &srs_dir,
                &generated.required_geosite_tags,
                &generated.required_geoip_tags,
            )
            .map_err(|e| format!("geoview conversion failed: {e}"))?;
        }

        let core_cfg_path = run_dir.join("global.json");
        fs::write(&core_cfg_path, &generated.config_text).map_err(|e| e.to_string())?;

        // Pre-validate with core's check subcommand
        let check_out = Command::new(&core_bin)
            .args(adapter.check_args(&core_cfg_path))
            .output()
            .map_err(|e| format!("failed to run core check: {e}"))?;
        if !check_out.status.success() {
            let err = format!(
                "Core config validation failed: {}",
                String::from_utf8_lossy(&check_out.stderr).trim()
            );
            self.last_error = Some(err.clone());
            self.append_log(&err);
            return Err(err);
        }

        // Spawn primary core
        let core_log = if snap.config.logging.log_node {
            Some(run_dir.join("core.log"))
        } else {
            None
        };
        self.spawn_managed(
            format!("core:{}", node.core_type.display_name()),
            core_bin.clone(),
            adapter.run_args(&core_cfg_path),
            core_log,
        )?;

        // Optional ipt2socks bridge when Redirect mode is requested on Tachyon
        if use_ipt2socks_fallback {
            if let Some(ipt2socks) = find_bin("ipt2socks") {
                self.spawn_managed(
                    "ipt2socks".into(),
                    ipt2socks,
                    vec![
                        "-l".into(),
                        redir_port.to_string(),
                        "-b".into(),
                        "0.0.0.0".into(),
                        "-B".into(),
                        "::".into(),
                        "-s".into(),
                        "127.0.0.1".into(),
                        "-p".into(),
                        snap.config.node_socks_port.to_string(),
                        "-o".into(),
                        "60".into(),
                        "-n".into(),
                        "65535".into(),
                        "-R".into(),
                    ],
                    None,
                )?;
            } else {
                self.stop();
                return Err("Redirect mode with Tachyon requires ipt2socks, or switch tcp_proxy_way to tproxy.".into());
            }
        }

        // Standalone DNS core when core didn't embed DNS
        if !core_embedded_dns || use_ipt2socks_fallback {
            let dns_core = match snap.config.dns.mode {
                DnsMode::SingBox => CoreType::SingBox,
                DnsMode::Xray => CoreType::Xray,
                _ => CoreType::Tachyon,
            };
            let dns_adapter = adapter_for(dns_core);
            let dns_bin = dns_adapter.binary_path(&snap.config.apps);
            if dns_bin.exists() {
                let dns_req = CoreRunRequest {
                    flag: "dns".into(),
                    dns_listen_port: Some(dns_listen_port),
                    dns_socks: Some(("127.0.0.1".into(), snap.config.node_socks_port)),
                    direct_dns_udp: Some((direct_dns_host.clone(), direct_dns_port)),
                    direct_dns_strategy: "UseIP".into(),
                    remote_dns_protocol: Some(snap.config.dns.remote_protocol),
                    remote_dns_server: Some((remote_dns_host, remote_dns_port)),
                    remote_dns_doh: Some(snap.config.dns.remote_dns_doh.clone()),
                    remote_dns_client_ip: snap.config.dns.remote_dns_client_ip.clone(),
                    remote_dns_strategy: if snap.config.dns.filter_proxy_ipv6 {
                        "UseIPv4".into()
                    } else {
                        "UseIP".into()
                    },
                    remote_rewrite_ttl: snap.config.dns.remote_rewrite_ttl,
                    dns_cache: snap.config.dns.cache,
                    srs_cache_dir: srs_dir.display().to_string(),
                    db_cache_dir: cache_dir.display().to_string(),
                    ..Default::default()
                };
                if let Ok(dns_gen) = dns_adapter.generate_config(&dns_req, &snap) {
                    let dns_cfg = run_dir.join("dns.json");
                    let _ = fs::write(&dns_cfg, &dns_gen.config_text);
                    let _ = self.spawn_managed(
                        "dns-core".into(),
                        dns_bin,
                        dns_adapter.run_args(&dns_cfg),
                        None,
                    );
                }
            }
        }

        // Spawn chinadns-ng + dedicated dnsmasq
        let rules_dir = PathBuf::from(&snap.config.rules.rules_dir);
        let (merged_gfw, merged_chn) =
            prepare_merged_domain_files(&snap.config, &rules_dir, &run_dir, &dnsmasq_conf_dir);
        let chinadns_bin = PathBuf::from(&snap.config.apps.chinadns_ng_file);
        let mut dns_upstream_port = dns_listen_port;
        if snap.config.dns.shunt == DnsShunt::ChinadnsNg && chinadns_bin.exists() {
            let chinadns_port = snap.config.forwarding.chinadns_port;
            let conf = render_chinadns_config(
                &snap.config,
                chinadns_port,
                &local_dns,
                dns_listen_port,
                &rules_dir,
                merged_gfw.as_deref(),
                merged_chn.as_deref(),
            );
            let conf_path = run_dir.join("chinadns_ng.conf");
            fs::write(&conf_path, conf).map_err(|e| e.to_string())?;
            let cdns_log = if snap.config.logging.log_chinadns_ng {
                Some(run_dir.join("chinadns_ng.log"))
            } else {
                None
            };
            self.spawn_managed(
                "chinadns-ng".into(),
                chinadns_bin,
                vec!["-C".into(), conf_path.display().to_string()],
                cdns_log,
            )?;
            dns_upstream_port = chinadns_port;
        }

        let mut dns_redirect_port = dns_upstream_port;
        let all_node_hosts: Vec<String> = snap
            .nodes
            .iter()
            .filter(|n| !n.address.is_empty())
            .map(|n| n.address.clone())
            .collect();
        write_vps_dns_bypass(&dnsmasq_conf_dir, &all_node_hosts, &local_dns);
        if let Some(dnsmasq_bin) = find_bin("dnsmasq") {
            let dm_port = snap.config.forwarding.dnsmasq_port;
            let dm_conf_path = run_dir.join("dnsmasq.conf");
            let dm_pid = run_dir.join("dnsmasq.pid");
            let dm_conf = render_dnsmasq_config(dm_port, dns_upstream_port, &dnsmasq_conf_dir, &dm_pid);
            fs::write(&dm_conf_path, dm_conf).map_err(|e| e.to_string())?;
            self.spawn_managed(
                "dnsmasq".into(),
                dnsmasq_bin,
                vec!["-k".into(), "-C".into(), dm_conf_path.display().to_string()],
                None,
            )?;
            dns_redirect_port = dm_port;
        }

        // Spawn enabled standalone Socks services
        if snap.config.socks_enabled {
            for s in snap.socks.iter().filter(|s| s.enabled) {
                if let Some(sn) = snap.find_node(&s.node) {
                    let s_adapter = adapter_for(sn.core_type);
                    let s_bin = s_adapter.binary_path(&snap.config.apps);
                    if s_bin.exists() {
                        let s_req = CoreRunRequest {
                            flag: format!("socks_{}", s.id),
                            node_id: Some(sn.id.clone()),
                            local_socks_address: Some(if s.bind_local { "127.0.0.1".into() } else { "0.0.0.0".into() }),
                            local_socks_port: Some(s.port),
                            local_http_address: if s.http_port > 0 { Some(if s.bind_local { "127.0.0.1".into() } else { "0.0.0.0".into() }) } else { None },
                            local_http_port: (s.http_port > 0).then_some(s.http_port),
                            direct_dns_udp: Some((direct_dns_host.clone(), direct_dns_port)),
                            ..Default::default()
                        };
                        if let Ok(sg) = s_adapter.generate_config(&s_req, &snap) {
                            let cfg_p = run_dir.join(format!("socks_{}.json", s.id));
                            let _ = fs::write(&cfg_p, &sg.config_text);
                            let _ = self.spawn_managed(
                                format!("socks:{}", s.id),
                                s_bin,
                                s_adapter.run_args(&cfg_p),
                                None,
                            );
                        }
                    }
                }
            }
        }

        // Build & atomically load nftables script (`nft -f`)
        let vps_hosts = collect_vps_hosts(&snap, &generated.direct_node_ids);
        let (mut vps_ipv4, vps_ipv6) = resolve_hosts_to_ips(&vps_hosts);
        if !direct_dns_host.is_empty() && direct_dns_host.parse::<std::net::Ipv4Addr>().is_ok() {
            vps_ipv4.push(direct_dns_host);
        }
        let chnroute_ipv4 = find_rule_file(&rules_dir, "chnroute")
            .map(|p| load_ip_list_file(&p, false))
            .unwrap_or_default();
        let chnroute_ipv6 = find_rule_file(&rules_dir, "chnroute6")
            .map(|p| load_ip_list_file(&p, true))
            .unwrap_or_default();
        let direct_ipv4 = find_rule_file(&rules_dir, "direct_ip")
            .map(|p| load_ip_list_file(&p, false))
            .unwrap_or_default();
        let proxy_ipv4 = find_rule_file(&rules_dir, "proxy_ip")
            .map(|p| load_ip_list_file(&p, false))
            .unwrap_or_default();
        let block_ipv4 = find_rule_file(&rules_dir, "block_ip")
            .map(|p| load_ip_list_file(&p, false))
            .unwrap_or_default();

        let nft_input = NftRenderInput {
            config: snap.config.clone(),
            redir_port,
            dns_redirect_port,
            effective_tcp_way,
            vps_ipv4,
            vps_ipv6,
            wan_ipv4: detect_wan_ipv4(),
            wan_ipv6: Vec::new(),
            chnroute_ipv4,
            chnroute_ipv6,
            direct_ipv4,
            proxy_ipv4,
            block_ipv4,
            acls: snap.acls.clone(),
            use_fakedns,
        };
        let nft_script = render_nft_script(&nft_input);
        let nft_path = run_dir.join("passwall_rs.nft");
        fs::write(&nft_path, &nft_script).map_err(|e| e.to_string())?;
        if let Err(e) = apply_nft(&nft_path, snap.config.forwarding.ipv6_tproxy) {
            self.stop();
            let err = format!("apply nftables failed: {e}");
            self.last_error = Some(err.clone());
            self.append_log(&err);
            return Err(err);
        }

        let elapsed = t0.elapsed().as_millis() as u64;
        self.running = true;
        self.active_node = Some(node.id);
        self.active_core = Some(node.core_type.display_name().into());
        self.reload_ms = Some(elapsed);
        self.append_log(&format!(
            "Started passwall-rs ({} / {}) atomically in {} ms.",
            self.active_core.as_deref().unwrap_or(""),
            node.remarks,
            elapsed
        ));
        Ok(self.status())
    }

    pub fn watchdog_tick(&mut self) {
        if !self.running {
            return;
        }
        let mut logs = Vec::new();
        for proc in &mut self.procs {
            if let Ok(Some(status)) = proc.child.try_wait() {
                if proc.restarts >= 10 {
                    logs.push(format!(
                        "Watchdog: {} exited ({status}), max restart limit (10) reached.",
                        proc.name
                    ));
                    continue;
                }
                proc.restarts += 1;
                logs.push(format!(
                    "Watchdog: {} exited ({status}), restarting (attempt {})...",
                    proc.name, proc.restarts
                ));
                if let Ok(child) = spawn_process(&proc.bin, &proc.args, proc.log_path.as_deref()) {
                    proc.child = child;
                }
            }
        }
        for line in logs {
            self.append_log(&line);
        }
    }

    fn spawn_managed(
        &mut self,
        name: String,
        bin: PathBuf,
        args: Vec<String>,
        log_path: Option<PathBuf>,
    ) -> Result<(), String> {
        let child = spawn_process(&bin, &args, log_path.as_deref())
            .map_err(|e| format!("failed to spawn {name} ({}): {e}", bin.display()))?;
        self.procs.push(ManagedProc {
            name,
            bin,
            args,
            log_path,
            child,
            restarts: 0,
        });
        Ok(())
    }
}

fn spawn_process(bin: &Path, args: &[String], log_path: Option<&Path>) -> std::io::Result<Child> {
    let mut cmd = Command::new(bin);
    cmd.args(args).stdin(Stdio::null());
    if let Some(lp) = log_path {
        let f = OpenOptions::new().create(true).append(true).open(lp)?;
        let f2 = f.try_clone()?;
        cmd.stdout(Stdio::from(f)).stderr(Stdio::from(f2));
    } else {
        cmd.stdout(Stdio::null()).stderr(Stdio::null());
    }
    cmd.spawn()
}

fn collect_vps_hosts(snap: &StoreSnapshot, ids: &[String]) -> Vec<String> {
    let mut hosts = Vec::new();
    for id in ids {
        if let Some(n) = snap.find_node(id) {
            if !n.address.is_empty() {
                hosts.push(n.address.clone());
            }
        }
    }
    for n in &snap.nodes {
        if !n.address.is_empty() && !hosts.contains(&n.address) {
            hosts.push(n.address.clone());
        }
    }
    hosts
}

fn detect_wan_ipv4() -> Vec<String> {
    let Ok(out) = Command::new("ip")
        .args(["-4", "-o", "addr", "show", "scope", "global"])
        .output()
    else {
        return Vec::new();
    };
    let mut ips = Vec::new();
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if let Some(idx) = parts.iter().position(|p| *p == "inet") {
            if let Some(cidr) = parts.get(idx + 1) {
                if let Some(ip) = cidr.split('/').next() {
                    ips.push(ip.to_string());
                }
            }
        }
    }
    ips
}

fn find_bin(name: &str) -> Option<PathBuf> {
    for dir in ["/usr/sbin", "/usr/bin", "/sbin", "/bin"] {
        let p = Path::new(dir).join(name);
        if p.exists() {
            return Some(p);
        }
    }
    None
}

fn split_host_port(raw: &str, default_port: u16) -> (String, u16) {
    if let Some((h, p)) = raw.rsplit_once('#').or_else(|| raw.rsplit_once(':')) {
        if let Ok(port) = p.parse::<u16>() {
            return (h.to_string(), port);
        }
    }
    (raw.to_string(), default_port)
}

pub fn read_proc_rss_kb(pid: u32) -> u64 {
    let Ok(text) = fs::read_to_string(format!("/proc/{pid}/status")) else {
        return 0;
    };
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            if let Some(num) = rest.split_whitespace().next() {
                return num.parse().unwrap_or(0);
            }
        }
    }
    0
}
