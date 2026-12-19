use crate::{
    CoreAdapter, CoreError, CoreRunRequest, GeneratedCoreConfig, ProtoProxyRequest, is_hostname,
    is_local_ip, normalize_duration, parse_doh, parse_wireguard_reserved, sha256_hex_to_base64,
};
use base64::Engine;
use pw_model::{
    AppConfig, ChainProxy, CoreType, Node, Protocol, RemoteDnsProtocol, ShuntRule, StoreSnapshot,
    TcpProxyWay, TransportConfig,
};
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Flavor {
    Tachyon,
    SingBox,
}

pub struct TachyonAdapter;
pub struct SingBoxAdapter;

impl CoreAdapter for TachyonAdapter {
    fn core_type(&self) -> CoreType {
        CoreType::Tachyon
    }
    fn binary_path(&self, apps: &AppConfig) -> PathBuf {
        PathBuf::from(&apps.tachyon_file)
    }
    fn supports_redirect(&self) -> bool {
        false
    }
    fn check_args(&self, config_path: &Path) -> Vec<String> {
        vec!["check".into(), "-c".into(), config_path.display().to_string()]
    }
    fn run_args(&self, config_path: &Path) -> Vec<String> {
        vec!["run".into(), "-c".into(), config_path.display().to_string()]
    }
    fn generate_config(
        &self,
        req: &CoreRunRequest,
        snap: &StoreSnapshot,
    ) -> Result<GeneratedCoreConfig, CoreError> {
        build_for_flavor(Flavor::Tachyon, req, snap)
    }
    fn generate_proto_config(&self, req: &ProtoProxyRequest) -> Result<String, CoreError> {
        build_proto_config(req)
    }
}

impl CoreAdapter for SingBoxAdapter {
    fn core_type(&self) -> CoreType {
        CoreType::SingBox
    }
    fn binary_path(&self, apps: &AppConfig) -> PathBuf {
        PathBuf::from(&apps.sing_box_file)
    }
    fn supports_redirect(&self) -> bool {
        true
    }
    fn check_args(&self, config_path: &Path) -> Vec<String> {
        vec!["check".into(), "-c".into(), config_path.display().to_string()]
    }
    fn run_args(&self, config_path: &Path) -> Vec<String> {
        vec!["run".into(), "-c".into(), config_path.display().to_string()]
    }
    fn generate_config(
        &self,
        req: &CoreRunRequest,
        snap: &StoreSnapshot,
    ) -> Result<GeneratedCoreConfig, CoreError> {
        build_for_flavor(Flavor::SingBox, req, snap)
    }
    fn generate_proto_config(&self, req: &ProtoProxyRequest) -> Result<String, CoreError> {
        build_proto_config(req)
    }
}

struct BuildState {
    flavor: Flavor,
    outbounds: Vec<Value>,
    endpoints: Vec<Value>,
    inbounds: Vec<Value>,
    route_rules: Vec<Value>,
    rule_sets: BTreeMap<String, Value>,
    dns_domain_rules: Vec<DnsDomainRule>,
    extra_dns_servers: BTreeMap<String, (Value, Vec<String>)>,
    dns_hostnames: BTreeSet<String>,
    direct_node_ids: BTreeSet<String>,
    geosite_tags: BTreeSet<String>,
    geoip_tags: BTreeSet<String>,
    fragment: bool,
    record_fragment: bool,
    srs_cache_dir: String,
    visiting_nodes: Vec<String>,
    emitted_tags: BTreeSet<String>,
}

#[derive(Clone)]
struct DnsDomainRule {
    shunt_tag: String,
    outbound_tag: String,
    domain: Vec<String>,
    domain_suffix: Vec<String>,
    domain_keyword: Vec<String>,
    domain_regex: Vec<String>,
    rule_set: Vec<String>,
    fakedns: bool,
    invert: bool,
}

fn build_for_flavor(
    flavor: Flavor,
    req: &CoreRunRequest,
    snap: &StoreSnapshot,
) -> Result<GeneratedCoreConfig, CoreError> {
    let (fragment, record_fragment) = match flavor {
        Flavor::Tachyon => (
            snap.config.tls_fragment.tachyon_fragment,
            snap.config.tls_fragment.tachyon_record_fragment,
        ),
        Flavor::SingBox => (
            snap.config.tls_fragment.singbox_fragment,
            snap.config.tls_fragment.singbox_record_fragment,
        ),
    };

    let srs_dir = if req.srs_cache_dir.is_empty() {
        format!("{}/singbox_srss", snap.config.runtime.cache_dir.trim_end_matches('/'))
    } else {
        req.srs_cache_dir.trim_end_matches('/').to_string()
    };

    let mut st = BuildState {
        flavor,
        outbounds: Vec::new(),
        endpoints: Vec::new(),
        inbounds: Vec::new(),
        route_rules: Vec::new(),
        rule_sets: BTreeMap::new(),
        dns_domain_rules: Vec::new(),
        extra_dns_servers: BTreeMap::new(),
        dns_hostnames: BTreeSet::new(),
        direct_node_ids: BTreeSet::new(),
        geosite_tags: BTreeSet::new(),
        geoip_tags: BTreeSet::new(),
        fragment,
        record_fragment,
        srs_cache_dir: srs_dir,
        visiting_nodes: Vec::new(),
        emitted_tags: BTreeSet::new(),
    };

    // 1. Inbounds
    if let Some(socks_port) = req.local_socks_port {
        let mut ib = Map::new();
        ib.insert("type".into(), json!("socks"));
        ib.insert("tag".into(), json!("socks-in"));
        ib.insert(
            "listen".into(),
            json!(req.local_socks_address.as_deref().unwrap_or("0.0.0.0")),
        );
        ib.insert("listen_port".into(), json!(socks_port));
        if let (Some(u), Some(p)) = (&req.local_socks_username, &req.local_socks_password) {
            if !u.is_empty() && !p.is_empty() {
                ib.insert("users".into(), json!([{ "username": u, "password": p }]));
            }
        }
        st.inbounds.push(Value::Object(ib));
        st.route_rules.push(json!({ "action": "sniff", "inbound": "socks-in" }));
    }

    if let Some(http_port) = req.local_http_port {
        let mut ib = Map::new();
        ib.insert("type".into(), json!("http"));
        ib.insert("tag".into(), json!("http-in"));
        ib.insert(
            "listen".into(),
            json!(req.local_http_address.as_deref().unwrap_or("0.0.0.0")),
        );
        ib.insert("listen_port".into(), json!(http_port));
        if let (Some(u), Some(p)) = (&req.local_http_username, &req.local_http_password) {
            if !u.is_empty() && !p.is_empty() {
                ib.insert("users".into(), json!([{ "username": u, "password": p }]));
            }
        }
        st.inbounds.push(Value::Object(ib));
    }

    if let Some(redir_port) = req.redir_port {
        if flavor == Flavor::SingBox && req.tcp_proxy_way == TcpProxyWay::Redirect {
            st.inbounds.push(json!({
                "type": "redirect",
                "tag": "redirect_tcp",
                "listen": "::",
                "listen_port": redir_port
            }));
            st.route_rules
                .push(json!({ "action": "sniff", "inbound": "redirect_tcp" }));
            st.inbounds.push(json!({
                "type": "tproxy",
                "tag": "tproxy_udp",
                "listen": "::",
                "listen_port": redir_port,
                "network": "udp"
            }));
            st.route_rules
                .push(json!({ "action": "sniff", "inbound": "tproxy_udp" }));
        } else {
            // tachyon-core supports tproxy (TCP+UDP) and rejects redirect.
            st.inbounds.push(json!({
                "type": "tproxy",
                "tag": "tproxy",
                "listen": "::",
                "listen_port": redir_port
            }));
            st.route_rules
                .push(json!({ "action": "sniff", "inbound": "tproxy" }));
        }
    }

    // 2. Outbounds & Shunt rules
    let mut default_outbound_tag: Option<String> = None;
    let mut inner_fakedns = false;
    let mut remote_dns_fake = req.remote_dns_fake;

    if let Some(ref node_id) = req.node_id {
        let node = resolve_node(node_id, snap)?;
        if node.protocol == Protocol::Shunt {
            let shunt = node.shunt.as_ref().cloned().unwrap_or_default();
            inner_fakedns = shunt.fakedns;
            if shunt.fakedns && shunt.default_fakedns {
                remote_dns_fake = true;
            }
            let def_tag = resolve_shunt_target(
                &mut st,
                "default",
                &shunt.default_node,
                None,
                snap,
            )?;
            default_outbound_tag = Some(def_tag.clone());

            for rule in &snap.shunt_rules {
                if shunt.shunt_group != rule.group {
                    continue;
                }
                let Some(rt) = shunt.rules.get(&rule.id) else {
                    continue;
                };
                let mut ob_tag = resolve_shunt_target(
                    &mut st,
                    &rule.id,
                    &rt.target,
                    rt.proxy_tag.as_deref(),
                    snap,
                )?;
                if ob_tag == "default" {
                    ob_tag = def_tag.clone();
                }
                emit_shunt_rule(&mut st, rule, &ob_tag, inner_fakedns && rt.fakedns, req);
            }

            // Reject QUIC/UDP 443 when domain sniffing did not resolve a domain.
            st.route_rules.push(json!({
                "type": "logical",
                "mode": "and",
                "rules": [
                    {
                        "type": "logical",
                        "mode": "or",
                        "rules": [
                            { "network": ["udp"], "port": [443] },
                            { "protocol": ["quic"] }
                        ]
                    },
                    { "domain_regex": [".+"], "invert": true }
                ],
                "action": "reject"
            }));
        } else {
            let tag = emit_node_outbound(&mut st, &node, None, snap)?;
            default_outbound_tag = Some(tag);
        }
    }

    // 3. DNS configuration
    let mut hosts_predefined: BTreeMap<String, String> = BTreeMap::new();
    let mut experimental: Option<Value> = None;
    let mut dns_servers: Vec<Value> = Vec::new();
    let mut dns_rules: Vec<Value> = Vec::new();
    let mut has_direct_dns = false;
    let mut dns_final: Option<String> = None;
    let mut dns_strategy: Option<String> = None;
    let mut dns_disable_cache = false;
    let mut dns_reverse_mapping = false;

    if let Some(dns_port) = req.dns_listen_port {
        dns_disable_cache = !req.dns_cache;
        dns_reverse_mapping = true;

        let mut default_out_tag = default_outbound_tag.clone();
        if let Some((ref addr, port)) = req.dns_socks {
            let tag = "dns_socks_out".to_string();
            st.outbounds.insert(
                0,
                json!({
                    "type": "socks",
                    "tag": tag,
                    "server": addr,
                    "server_port": port,
                    "detour": "direct"
                }),
            );
            default_out_tag = Some(tag);
        }

        let remote_strategy = map_dns_strategy(&req.remote_dns_strategy);
        let direct_strategy = map_dns_strategy(&req.direct_dns_strategy);

        let mut remote_server = Map::new();
        remote_server.insert("tag".into(), json!("remote"));
        remote_server.insert("domain_resolver".into(), json!("direct"));
        if let Some(ref d) = default_out_tag {
            remote_server.insert("detour".into(), json!(d));
        }

        let proto = req.remote_dns_protocol.unwrap_or(RemoteDnsProtocol::Tcp);
        match proto {
            RemoteDnsProtocol::Udp | RemoteDnsProtocol::Quic => {
                let (addr, port) = req
                    .remote_dns_server
                    .clone()
                    .unwrap_or_else(|| ("1.1.1.1".into(), if proto == RemoteDnsProtocol::Quic { 853 } else { 53 }));
                remote_server.insert(
                    "type".into(),
                    json!(if proto == RemoteDnsProtocol::Quic { "quic" } else { "udp" }),
                );
                remote_server.insert("server".into(), json!(addr));
                remote_server.insert("server_port".into(), json!(port));
            }
            RemoteDnsProtocol::Tcp | RemoteDnsProtocol::Tls => {
                let (addr, port) = req
                    .remote_dns_server
                    .clone()
                    .unwrap_or_else(|| ("1.1.1.1".into(), if proto == RemoteDnsProtocol::Tls { 853 } else { 53 }));
                remote_server.insert(
                    "type".into(),
                    json!(if proto == RemoteDnsProtocol::Tls { "tls" } else { "tcp" }),
                );
                remote_server.insert("server".into(), json!(addr));
                remote_server.insert("server_port".into(), json!(port));
            }
            RemoteDnsProtocol::Doh | RemoteDnsProtocol::Http3 => {
                let doh_str = req
                    .remote_dns_doh
                    .as_deref()
                    .unwrap_or("https://1.1.1.1/dns-query");
                if let Some(parsed) = parse_doh(doh_str) {
                    remote_server.insert(
                        "type".into(),
                        json!(if proto == RemoteDnsProtocol::Http3 { "h3" } else { "https" }),
                    );
                    remote_server.insert("server".into(), json!(parsed.hostname));
                    remote_server.insert("server_port".into(), json!(parsed.port));
                    remote_server.insert("path".into(), json!(parsed.path));
                    if is_hostname(&parsed.hostname) {
                        if let Some(ip) = parsed.hostip {
                            hosts_predefined.insert(parsed.hostname.clone(), ip);
                            remote_server.insert("domain_resolver".into(), json!("hosts"));
                        } else {
                            st.dns_hostnames.insert(parsed.hostname);
                        }
                    }
                }
            }
        }
        if remote_server
            .get("server")
            .and_then(Value::as_str)
            .is_some_and(is_local_ip)
        {
            remote_server.insert("detour".into(), json!("direct"));
        }
        dns_servers.push(Value::Object(remote_server.clone()));

        let fakedns_tag = "remote_fakeip";
        if remote_dns_fake || inner_fakedns {
            dns_servers.push(json!({
                "tag": fakedns_tag,
                "type": "fakeip",
                "inet4_range": "198.18.0.0/16",
                "inet6_range": "2001:2::/48"
            }));
            let db_dir = if req.db_cache_dir.is_empty() {
                snap.config.runtime.cache_dir.trim_end_matches('/').to_string()
            } else {
                req.db_cache_dir.trim_end_matches('/').to_string()
            };
            let prefix = match flavor {
                Flavor::Tachyon => "tachyon",
                Flavor::SingBox => "singbox",
            };
            experimental = Some(json!({
                "cache_file": {
                    "enabled": true,
                    "store_fakeip": true,
                    "path": format!("{db_dir}/{prefix}_{}.db", req.flag)
                }
            }));
        }

        if let Some((ref addr, port)) = req.direct_dns_udp {
            dns_servers.push(json!({
                "tag": "direct",
                "type": "udp",
                "server": addr,
                "server_port": port,
                "detour": "direct"
            }));
            has_direct_dns = true;
        } else if let Some((ref addr, port)) = req.direct_dns_tcp {
            dns_servers.push(json!({
                "tag": "direct",
                "type": "tcp",
                "server": addr,
                "server_port": port,
                "detour": "direct"
            }));
            has_direct_dns = true;
        }

        let mut default_dns_flag = "remote";
        if req.dns_socks.is_none() {
            if let (Some(nid), Some(_)) = (&req.node_id, req.redir_port) {
                if let Some(n) = snap.find_node(nid) {
                    if n.protocol == Protocol::Shunt
                        && n.shunt
                            .as_ref()
                            .is_some_and(|s| s.default_node == "_direct")
                    {
                        default_dns_flag = "direct";
                    }
                }
            } else {
                default_dns_flag = "direct";
            }
        }
        dns_final = Some(default_dns_flag.into());
        dns_strategy = Some("prefer_ipv6".into());

        // Shunt-ordered DNS rules
        for d in &st.dns_domain_rules {
            let mut rule = Map::new();
            rule.insert("action".into(), json!("route"));
            if !d.domain.is_empty() {
                rule.insert("domain".into(), json!(d.domain));
            }
            if !d.domain_suffix.is_empty() {
                rule.insert("domain_suffix".into(), json!(d.domain_suffix));
            }
            if !d.domain_keyword.is_empty() {
                rule.insert("domain_keyword".into(), json!(d.domain_keyword));
            }
            if !d.domain_regex.is_empty() {
                rule.insert("domain_regex".into(), json!(d.domain_regex));
            }
            if !d.rule_set.is_empty() {
                rule.insert("rule_set".into(), json!(d.rule_set));
            }
            if d.invert {
                rule.insert("invert".into(), json!(true));
            }
            if d.outbound_tag == "block" {
                rule.insert("action".into(), json!("predefined"));
                rule.insert("rcode".into(), json!("NOERROR"));
                dns_rules.push(Value::Object(rule));
                continue;
            }
            if d.outbound_tag == "direct" {
                if let Some(qt) = blocked_query_type(direct_strategy) {
                    let mut br = rule.clone();
                    br.insert("action".into(), json!("predefined"));
                    br.insert("rcode".into(), json!("NOERROR"));
                    br.insert("query_type".into(), json!([qt]));
                    dns_rules.push(Value::Object(br));
                }
                rule.insert("server".into(), json!("direct"));
                rule.insert("disable_cache".into(), json!(false));
                dns_rules.push(Value::Object(rule));
                continue;
            }
            // Proxy shunt DNS rule
            if let Some(qt) = blocked_query_type(remote_strategy) {
                let mut br = rule.clone();
                br.insert("action".into(), json!("predefined"));
                br.insert("rcode".into(), json!("NOERROR"));
                br.insert("query_type".into(), json!([qt]));
                dns_rules.push(Value::Object(br));
            }
            let mut srv_tag = "remote".to_string();
            if Some(&d.outbound_tag) != default_outbound_tag.as_ref() {
                let mut cloned = remote_server.clone();
                cloned.insert("tag".into(), json!(d.shunt_tag));
                if !cloned
                    .get("server")
                    .and_then(Value::as_str)
                    .is_some_and(is_local_ip)
                {
                    cloned.insert("detour".into(), json!(d.outbound_tag));
                }
                dns_servers.push(Value::Object(cloned));
                srv_tag = d.shunt_tag.clone();
            }
            if d.fakedns {
                let mut fk = rule.clone();
                fk.insert("server".into(), json!(fakedns_tag));
                fk.insert("rewrite_ttl".into(), json!(1));
                fk.insert("disable_cache".into(), json!(true));
                fk.insert("query_type".into(), json!(allowed_query_types(remote_strategy)));
                dns_rules.push(Value::Object(fk));
            }
            rule.insert("server".into(), json!(srv_tag));
            rule.insert("disable_cache".into(), json!(false));
            rule.insert("rewrite_ttl".into(), json!(req.remote_rewrite_ttl.max(1)));
            if let Some(ref cip) = req.remote_dns_client_ip {
                if !cip.is_empty() {
                    rule.insert("client_subnet".into(), json!(cip));
                }
            }
            dns_rules.push(Value::Object(rule));
        }

        if default_dns_flag == "remote" {
            if let Some(qt) = blocked_query_type(remote_strategy) {
                dns_rules.push(json!({
                    "query_type": [qt],
                    "action": "predefined",
                    "rcode": "NOERROR"
                }));
            }
            if remote_dns_fake {
                dns_rules.push(json!({
                    "query_type": allowed_query_types(remote_strategy),
                    "server": fakedns_tag,
                    "disable_cache": true,
                    "rewrite_ttl": 1
                }));
            }
            dns_rules.push(json!({
                "server": "remote",
                "disable_cache": true,
                "rewrite_ttl": req.remote_rewrite_ttl.max(1)
            }));
        }

        st.inbounds.push(json!({
            "type": "direct",
            "tag": "dns-in",
            "listen": "127.0.0.1",
            "listen_port": dns_port
        }));
        st.route_rules
            .push(json!({ "action": "sniff", "inbound": "dns-in" }));
        st.route_rules
            .insert(0, json!({ "action": "hijack-dns", "inbound": "dns-in" }));
    }

    if !has_direct_dns {
        if let Some((ref addr, port)) = req.direct_dns_udp {
            dns_servers.push(json!({
                "tag": "direct",
                "type": "udp",
                "server": addr,
                "server_port": port,
                "detour": "direct"
            }));
        } else if let Some((ref addr, port)) = req.direct_dns_tcp {
            dns_servers.push(json!({
                "tag": "direct",
                "type": "tcp",
                "server": addr,
                "server_port": port,
                "detour": "direct"
            }));
        } else {
            dns_servers.push(json!({ "type": "local", "tag": "direct" }));
        }
    }

    // Extra per-node DNS servers
    for (_, (srv, domains)) in &st.extra_dns_servers {
        let tag = srv.get("tag").and_then(Value::as_str).unwrap_or("direct");
        dns_servers.push(srv.clone());
        dns_rules.insert(
            0,
            json!({
                "action": "route",
                "server": tag,
                "disable_cache": false,
                "domain": domains
            }),
        );
    }

    if !st.dns_hostnames.is_empty() {
        let hostnames: Vec<&String> = st.dns_hostnames.iter().collect();
        dns_rules.insert(
            0,
            json!({
                "query_type": ["A", "AAAA"],
                "domain": hostnames,
                "server": "direct"
            }),
        );
    }

    // ECH DNS auto-injection
    let mut ech_domains = BTreeSet::new();
    for ob in &mut st.outbounds {
        let needs_ech_dns = ob
            .get("tls")
            .and_then(|t| t.get("ech"))
            .is_some_and(|e| e.get("enabled") == Some(&json!(true)) && e.get("config").is_none());
        if needs_ech_dns {
            let qname = ob
                .get("tls")
                .and_then(|t| t.get("ech"))
                .and_then(|e| e.get("query_server_name"))
                .and_then(Value::as_str)
                .or_else(|| ob.get("tls").and_then(|t| t.get("server_name")).and_then(Value::as_str))
                .or_else(|| ob.get("server").and_then(Value::as_str).filter(|s| is_hostname(s)))
                .map(str::to_string);
            if let Some(q) = qname {
                ech_domains.insert(q);
                if let Some(obj) = ob.as_object_mut() {
                    let dr = obj
                        .entry("domain_resolver")
                        .or_insert_with(|| json!({}));
                    if let Some(dr_obj) = dr.as_object_mut() {
                        dr_obj.insert("server".into(), json!("ech-dns"));
                    }
                }
            }
        }
    }
    if !ech_domains.is_empty() {
        dns_servers.push(json!({
            "tag": "ech-dns",
            "type": "https",
            "server": "223.5.5.5"
        }));
        let doms: Vec<&String> = ech_domains.iter().collect();
        dns_rules.insert(0, json!({ "domain": doms, "server": "ech-dns" }));
    }

    // Hosts DNS server + rule
    let mut hosts_srv = Map::new();
    hosts_srv.insert("tag".into(), json!("hosts"));
    hosts_srv.insert("type".into(), json!("hosts"));
    if !hosts_predefined.is_empty() {
        hosts_srv.insert("predefined".into(), json!(hosts_predefined));
    }
    dns_servers.push(Value::Object(hosts_srv));
    dns_rules.insert(
        0,
        json!({
            "preferred_by": "hosts",
            "action": "route",
            "server": "hosts"
        }),
    );

    let mut dns_obj = Map::new();
    dns_obj.insert("servers".into(), Value::Array(dns_servers));
    dns_obj.insert("rules".into(), Value::Array(dns_rules));
    if let Some(f) = dns_final {
        dns_obj.insert("final".into(), json!(f));
    }
    if let Some(s) = dns_strategy {
        dns_obj.insert("strategy".into(), json!(s));
    }
    if req.dns_listen_port.is_some() {
        dns_obj.insert("disable_cache".into(), json!(dns_disable_cache));
        dns_obj.insert("disable_expire".into(), json!(false));
        dns_obj.insert("reverse_mapping".into(), json!(dns_reverse_mapping));
    }

    // 4. Finalize outbounds & route
    let http_proxy_tag = default_outbound_tag
        .as_deref()
        .filter(|t| *t != "block" && *t != "direct")
        .unwrap_or("direct")
        .to_string();

    st.outbounds.push(json!({
        "type": "direct",
        "tag": "direct",
        "routing_mark": 255
    }));

    let mut route_obj = Map::new();
    match flavor {
        Flavor::Tachyon => {
            route_obj.insert("default_domain_resolver".into(), json!("direct"));
        }
        Flavor::SingBox => {
            route_obj.insert("default_domain_resolver".into(), json!({ "server": "direct" }));
        }
    }
    if default_outbound_tag.as_deref() == Some("block") {
        st.route_rules.push(json!({ "action": "reject" }));
    } else if let Some(ref f) = default_outbound_tag {
        route_obj.insert("final".into(), json!(f));
    }
    route_obj.insert("rules".into(), Value::Array(st.route_rules));
    if !st.rule_sets.is_empty() {
        route_obj.insert(
            "rule_set".into(),
            Value::Array(st.rule_sets.into_values().collect()),
        );
    }

    let log_level = if req.log_level == "warning" {
        "warn"
    } else if req.log_level.is_empty() {
        "warn"
    } else {
        req.log_level.as_str()
    };

    let mut root = Map::new();
    root.insert(
        "log".into(),
        json!({
            "disabled": !req.log_enabled,
            "level": log_level,
            "timestamp": true,
            "output": if req.log_file.is_empty() { "/dev/null" } else { req.log_file.as_str() }
        }),
    );
    root.insert("dns".into(), Value::Object(dns_obj));
    if !st.endpoints.is_empty() {
        root.insert("endpoints".into(), Value::Array(st.endpoints));
    }
    root.insert("inbounds".into(), Value::Array(st.inbounds));
    root.insert("outbounds".into(), Value::Array(st.outbounds));
    root.insert("route".into(), Value::Object(route_obj));
    if let Some(exp) = experimental {
        root.insert("experimental".into(), exp);
    }
    root.insert(
        "http_clients".into(),
        json!([
            { "tag": "remote_http_client", "detour": http_proxy_tag },
            { "tag": "direct_http_client", "detour": "direct" }
        ]),
    );

    let config_text = serde_json::to_string_pretty(&Value::Object(root))?;
    Ok(GeneratedCoreConfig {
        config_text,
        direct_node_ids: st.direct_node_ids.into_iter().collect(),
        required_geosite_tags: st.geosite_tags.into_iter().collect(),
        required_geoip_tags: st.geoip_tags.into_iter().collect(),
    })
}

fn resolve_node(id: &str, snap: &StoreSnapshot) -> Result<Node, CoreError> {
    if let Some(n) = snap.find_node(id) {
        return Ok(n.clone());
    }
    if let Some(s) = snap.find_socks(id) {
        return Ok(Node {
            id: s.id.clone(),
            remarks: format!("socks[{}]", s.port),
            core_type: CoreType::Tachyon,
            protocol: Protocol::Socks,
            address: "127.0.0.1".into(),
            port: s.port,
            uot: true,
            ..Default::default()
        });
    }
    Err(CoreError::NodeNotFound(id.to_string()))
}

fn resolve_shunt_target(
    st: &mut BuildState,
    rule_name: &str,
    target: &str,
    proxy_tag: Option<&str>,
    snap: &StoreSnapshot,
) -> Result<String, CoreError> {
    match target {
        "_direct" => Ok("direct".into()),
        "_blackhole" => Ok("block".into()),
        "_default" if rule_name != "default" => Ok("default".into()),
        node_id => {
            if let Some(pre_id) = proxy_tag.filter(|p| *p != node_id) {
                let mut pre = resolve_node(pre_id, snap)?;
                pre.chain_proxy = Some(ChainProxy::Landing {
                    node_id: node_id.to_string(),
                });
                emit_node_outbound(st, &pre, Some(rule_name), snap)
            } else {
                let node = resolve_node(node_id, snap)?;
                emit_node_outbound(st, &node, Some(rule_name), snap)
            }
        }
    }
}

const MAX_OUTBOUND_CHAIN_DEPTH: usize = 64;

fn emit_node_outbound(
    st: &mut BuildState,
    node: &Node,
    tag_prefix: Option<&str>,
    snap: &StoreSnapshot,
) -> Result<String, CoreError> {
    if let Some(pos) = st.visiting_nodes.iter().position(|id| id == &node.id) {
        let mut cycle: Vec<&str> = st.visiting_nodes[pos..].iter().map(String::as_str).collect();
        cycle.push(node.id.as_str());
        return Err(CoreError::InvalidConfig(format!(
            "node reference cycle detected: {}",
            cycle.join(" -> ")
        )));
    }
    if st.visiting_nodes.len() >= MAX_OUTBOUND_CHAIN_DEPTH {
        return Err(CoreError::InvalidConfig(format!(
            "node chain depth exceeded maximum limit ({MAX_OUTBOUND_CHAIN_DEPTH}) at node '{}'",
            node.id
        )));
    }
    st.visiting_nodes.push(node.id.clone());
    let res = emit_node_outbound_inner(st, node, tag_prefix, snap);
    st.visiting_nodes.pop();
    res
}

fn apply_landing_chain(
    st: &mut BuildState,
    node: &Node,
    base_tag: String,
    snap: &StoreSnapshot,
) -> Result<String, CoreError> {
    if let Some(ChainProxy::Landing { ref node_id }) = node.chain_proxy {
        if st.visiting_nodes.iter().any(|id| id == node_id) {
            return Err(CoreError::InvalidConfig(format!(
                "node reference cycle detected via landing proxy: {} -> {}",
                node.id, node_id
            )));
        }
        if st.visiting_nodes.len() >= MAX_OUTBOUND_CHAIN_DEPTH {
            return Err(CoreError::InvalidConfig(format!(
                "node chain depth exceeded maximum limit ({MAX_OUTBOUND_CHAIN_DEPTH}) at landing '{}'",
                node_id
            )));
        }
        let landing = resolve_node(node_id, snap)?;
        if matches!(
            landing.protocol,
            Protocol::UrlTest | Protocol::Balancing | Protocol::Shunt | Protocol::Iface
        ) {
            return Err(CoreError::InvalidConfig(format!(
                "landing node '{}' has unsupported special protocol `{:?}`",
                landing.id, landing.protocol
            )));
        }
        let landing_tag = format!(
            "{base_tag} -> {}:{}",
            landing.id,
            if landing.remarks.is_empty() {
                &landing.id
            } else {
                &landing.remarks
            }
        );
        if st.emitted_tags.insert(landing_tag.clone()) {
            let landing_val =
                build_single_outbound(st, &landing, &landing_tag, Some(&base_tag), None)?;
            let landing_ep = matches!(landing.protocol, Protocol::Wireguard | Protocol::Amneziawg)
                || (st.flavor == Flavor::SingBox && landing.protocol == Protocol::Masque);
            if landing_ep {
                st.endpoints.push(landing_val);
            } else {
                st.outbounds.push(landing_val);
            }
        }
        return Ok(landing_tag);
    }
    Ok(base_tag)
}

fn emit_node_outbound_inner(
    st: &mut BuildState,
    node: &Node,
    tag_prefix: Option<&str>,
    snap: &StoreSnapshot,
) -> Result<String, CoreError> {
    let emitted_tag = match node.protocol {
        Protocol::UrlTest | Protocol::Balancing => {
            let ut_tag = format!("urltest-{}", node.id);
            if !st.emitted_tags.contains(&ut_tag) {
                let ut = node.urltest.as_ref().cloned().unwrap_or_default();
                let mut members = Vec::new();
                let mut seen_member_ids = BTreeSet::new();
                let mut seen_tags = BTreeSet::new();
                for mid in &ut.nodes {
                    if !seen_member_ids.insert(mid.clone()) {
                        continue;
                    }
                    let child = resolve_node(mid, snap)?;
                    let child_prefix = format!("ut-{mid}");
                    let tag = emit_node_outbound(st, &child, Some(&child_prefix), snap)?;
                    if seen_tags.insert(tag.clone()) {
                        members.push(tag);
                    }
                }
                if members.is_empty() {
                    return Err(CoreError::InvalidConfig(format!(
                        "urltest node {} has no valid members",
                        node.id
                    )));
                }
                if st.emitted_tags.insert(ut_tag.clone()) {
                    st.outbounds.push(json!({
                        "type": "urltest",
                        "tag": ut_tag,
                        "outbounds": members,
                        "url": ut.url.as_deref().unwrap_or("https://www.gstatic.com/generate_204"),
                        "interval": normalize_duration(ut.interval.as_deref(), "3m"),
                        "tolerance": ut.tolerance.unwrap_or(50),
                        "idle_timeout": normalize_duration(ut.idle_timeout.as_deref(), "30m"),
                        "interrupt_exist_connections": ut.interrupt_exist_connections
                    }));
                }
            }
            ut_tag
        }
        Protocol::Iface => {
            let tag = tag_prefix.unwrap_or(&node.id).to_string();
            if st.emitted_tags.insert(tag.clone()) {
                let mut ob = Map::new();
                ob.insert("type".into(), json!("direct"));
                ob.insert("tag".into(), json!(tag));
                if let Some(ref iface) = node.iface {
                    ob.insert("bind_interface".into(), json!(iface));
                }
                ob.insert("routing_mark".into(), json!(255));
                st.outbounds.push(Value::Object(ob));
            }
            tag
        }
        _ => {
            let base_tag = tag_prefix.unwrap_or(&node.id);
            let mut tag = if node.remarks.is_empty() {
                base_tag.to_string()
            } else {
                format!("{base_tag}:{}", node.remarks)
            };

            let mut detour = Some("direct".to_string());
            let mut bind_iface: Option<String> = None;

            if let Some(ChainProxy::Preproxy { ref node_id }) = node.chain_proxy {
                let pre = resolve_node(node_id, snap)?;
                let pre_tag = emit_node_outbound(st, &pre, None, snap)?;
                tag = format!("{pre_tag} -> {tag}");
                detour = Some(pre_tag);
            } else if let Some(ChainProxy::OutboundIface { ref iface }) = node.chain_proxy {
                detour = None;
                bind_iface = Some(iface.clone());
            }

            // ShadowTLS wrapper
            if let Some(ref stls) = node.shadowtls {
                let stls_tag = format!("{tag}_shadowtls");
                if st.emitted_tags.insert(stls_tag.clone()) {
                    let ver = if st.flavor == Flavor::Tachyon {
                        stls.version.max(2)
                    } else {
                        stls.version.max(1)
                    };
                    let mut stls_tls = Map::new();
                    stls_tls.insert("enabled".into(), json!(true));
                    if let Some(ref sni) = stls.server_name {
                        stls_tls.insert("server_name".into(), json!(sni));
                    }
                    if stls.utls {
                        stls_tls.insert(
                            "utls".into(),
                            json!({
                                "enabled": true,
                                "fingerprint": stls.fingerprint.as_deref().unwrap_or("chrome")
                            }),
                        );
                    }
                    let mut stls_ob = Map::new();
                    stls_ob.insert("type".into(), json!("shadowtls"));
                    stls_ob.insert("tag".into(), json!(stls_tag));
                    stls_ob.insert("server".into(), json!(node.address.to_ascii_lowercase()));
                    stls_ob.insert("server_port".into(), json!(node.port));
                    stls_ob.insert("version".into(), json!(ver));
                    if let Some(ref pw) = stls.password {
                        stls_ob.insert("password".into(), json!(pw));
                    }
                    stls_ob.insert("tls".into(), Value::Object(stls_tls));
                    stls_ob.insert("detour".into(), json!(detour.as_deref().unwrap_or("direct")));
                    if is_hostname(&node.address) {
                        stls_ob.insert("domain_resolver".into(), json!({ "server": "direct" }));
                    }
                    st.outbounds.push(Value::Object(stls_ob));
                }
                detour = Some(stls_tag);
            }

            if detour.as_deref() == Some("direct") && !node.address.is_empty() {
                st.direct_node_ids.insert(node.id.clone());
            }

            if st.emitted_tags.insert(tag.clone()) {
                let ob_value =
                    build_single_outbound(st, node, &tag, detour.as_deref(), bind_iface.as_deref())?;
                let is_endpoint = matches!(node.protocol, Protocol::Wireguard | Protocol::Amneziawg)
                    || (st.flavor == Flavor::SingBox && node.protocol == Protocol::Masque);
                if is_endpoint {
                    st.endpoints.push(ob_value);
                } else {
                    st.outbounds.push(ob_value);
                }
            }
            tag
        }
    };

    // Apply `ChainProxy::Landing` uniformly across BOTH special (URLTest/Balancing/Iface) and regular nodes
    apply_landing_chain(st, node, emitted_tag, snap)
}

fn build_single_outbound(
    st: &mut BuildState,
    node: &Node,
    tag: &str,
    detour: Option<&str>,
    bind_iface: Option<&str>,
) -> Result<Value, CoreError> {
    let addr = node.address.trim().to_ascii_lowercase();

    // WireGuard & AmneziaWG -> endpoints[]
    if matches!(node.protocol, Protocol::Wireguard | Protocol::Amneziawg) {
        let wg = node.wireguard.as_ref().cloned().unwrap_or_default();
        let mut peer = Map::new();
        peer.insert("address".into(), json!(addr));
        peer.insert("port".into(), json!(node.port));
        peer.insert("public_key".into(), json!(wg.peer_public_key));
        if let Some(ref psk) = wg.pre_shared_key.filter(|s| !s.is_empty()) {
            peer.insert("pre_shared_key".into(), json!(psk));
        }
        peer.insert("allowed_ips".into(), json!(["0.0.0.0/0", "::/0"]));
        if let Some(ka) = wg.keep_alive.filter(|v| *v > 0) {
            peer.insert("persistent_keepalive_interval".into(), json!(ka));
        }
        if let Some(ref res) = wg.reserved.as_deref().and_then(parse_wireguard_reserved) {
            peer.insert("reserved".into(), json!(res));
        }

        let mut ep = Map::new();
        ep.insert("type".into(), json!("wireguard"));
        ep.insert("tag".into(), json!(tag));
        ep.insert("address".into(), json!(wg.local_address));
        ep.insert("private_key".into(), json!(wg.private_key));
        if let Some(mtu) = wg.mtu {
            ep.insert("mtu".into(), json!(mtu));
        }
        ep.insert("peers".into(), json!([Value::Object(peer)]));
        if let Some(d) = detour {
            ep.insert("detour".into(), json!(d));
        }
        if let Some(iface) = bind_iface {
            ep.insert("bind_interface".into(), json!(iface));
        }
        if is_hostname(&addr) {
            ep.insert("domain_resolver".into(), build_domain_resolver(st, node));
        }
        if st.flavor == Flavor::Tachyon {
            if let Some(ref awg) = wg.amnezia {
                if let Some(v) = awg.jc { ep.insert("jc".into(), json!(v)); }
                if let Some(v) = awg.jmin { ep.insert("jmin".into(), json!(v)); }
                if let Some(v) = awg.jmax { ep.insert("jmax".into(), json!(v)); }
                if let Some(v) = awg.s1 { ep.insert("s1".into(), json!(v)); }
                if let Some(v) = awg.s2 { ep.insert("s2".into(), json!(v)); }
                if let Some(v) = awg.s3 { ep.insert("s3".into(), json!(v)); }
                if let Some(v) = awg.s4 { ep.insert("s4".into(), json!(v)); }
                insert_int_or_str(&mut ep, "h1", awg.h1.as_deref());
                insert_int_or_str(&mut ep, "h2", awg.h2.as_deref());
                insert_int_or_str(&mut ep, "h3", awg.h3.as_deref());
                insert_int_or_str(&mut ep, "h4", awg.h4.as_deref());
                if let Some(ref v) = awg.i1 { ep.insert("i1".into(), json!(v)); }
                if let Some(ref v) = awg.i2 { ep.insert("i2".into(), json!(v)); }
                if let Some(ref v) = awg.i3 { ep.insert("i3".into(), json!(v)); }
                if let Some(ref v) = awg.i4 { ep.insert("i4".into(), json!(v)); }
                if let Some(ref v) = awg.i5 { ep.insert("i5".into(), json!(v)); }
                if let Some(ref v) = awg.header_protection_key {
                    ep.insert("header_protection_key".into(), json!(v));
                }
            }
        }
        return Ok(Value::Object(ep));
    }

    let mut ob = Map::new();
    ob.insert("tag".into(), json!(tag));
    let clear_server = st.flavor == Flavor::SingBox && node.shadowtls.is_some();
    if !clear_server {
        ob.insert("server".into(), json!(addr));
        ob.insert("server_port".into(), json!(node.port));
    }
    if let Some(d) = detour {
        ob.insert("detour".into(), json!(d));
    }
    if let Some(iface) = bind_iface {
        ob.insert("bind_interface".into(), json!(iface));
    }
    if is_hostname(&addr) {
        ob.insert("domain_resolver".into(), build_domain_resolver(st, node));
    }

    let tls = build_tls(st, node);
    let transport = build_transport(st, node);
    let mux = build_mux(node);

    match node.protocol {
        Protocol::Vless => {
            ob.insert("type".into(), json!("vless"));
            ob.insert("uuid".into(), json!(node.uuid.as_deref().unwrap_or("")));
            if let Some(ref flow) = node.flow.as_deref().filter(|s| !s.is_empty()) {
                if node.tls.as_ref().is_some_and(|t| t.enabled) {
                    ob.insert("flow".into(), json!(flow));
                }
            }
            if st.flavor == Flavor::Tachyon {
                if let Some(ref enc) = node
                    .encryption
                    .as_deref()
                    .filter(|s| !s.is_empty() && *s != "none")
                {
                    ob.insert("encryption".into(), json!(enc));
                }
            }
            ob.insert("packet_encoding".into(), json!("xudp"));
            if let Some(t) = tls { ob.insert("tls".into(), t); }
            if let Some(tr) = transport { ob.insert("transport".into(), tr); }
            if let Some(m) = mux { ob.insert("multiplex".into(), m); }
        }
        Protocol::Vmess => {
            ob.insert("type".into(), json!("vmess"));
            ob.insert("uuid".into(), json!(node.uuid.as_deref().unwrap_or("")));
            ob.insert("security".into(), json!(node.security.as_deref().unwrap_or("auto")));
            ob.insert("alter_id".into(), json!(node.alter_id.unwrap_or(0)));
            ob.insert("global_padding".into(), json!(node.global_padding));
            ob.insert("authenticated_length".into(), json!(node.authenticated_length));
            ob.insert("packet_encoding".into(), json!(""));
            if let Some(t) = tls { ob.insert("tls".into(), t); }
            if let Some(tr) = transport { ob.insert("transport".into(), tr); }
            if let Some(m) = mux { ob.insert("multiplex".into(), m); }
        }
        Protocol::Trojan => {
            ob.insert("type".into(), json!("trojan"));
            ob.insert("password".into(), json!(node.password.as_deref().unwrap_or("")));
            if let Some(t) = tls { ob.insert("tls".into(), t); }
            if let Some(tr) = transport { ob.insert("transport".into(), tr); }
            if let Some(m) = mux { ob.insert("multiplex".into(), m); }
        }
        Protocol::Shadowsocks => {
            ob.insert("type".into(), json!("shadowsocks"));
            ob.insert("method".into(), json!(node.method.as_deref().unwrap_or("aes-128-gcm")));
            ob.insert("password".into(), json!(node.password.as_deref().unwrap_or("")));
            if let Some(ref pl) = node.plugin {
                ob.insert("plugin".into(), json!(pl.name));
                if let Some(ref opts) = pl.opts {
                    ob.insert("plugin_opts".into(), json!(opts));
                }
            }
            if node.uot {
                ob.insert("udp_over_tcp".into(), json!({ "enabled": true, "version": 2 }));
            }
            if let Some(m) = mux { ob.insert("multiplex".into(), m); }
        }
        Protocol::Hysteria2 => {
            let hy = node.hysteria2.as_ref().cloned().unwrap_or_default();
            ob.insert("type".into(), json!("hysteria2"));
            ob.insert("password".into(), json!(node.password.as_deref().unwrap_or("")));
            if let Some(ref hop) = hy.hop_ports.as_deref().filter(|s| !s.is_empty()) {
                let ports: Vec<String> = hop
                    .replace('-', ":")
                    .split(',')
                    .map(|p| p.trim().to_string())
                    .filter(|p| p.contains(':'))
                    .collect();
                if !ports.is_empty() {
                    ob.remove("server_port");
                    ob.insert("server_ports".into(), json!(ports));
                    let iv = hy.hop_interval.as_deref().unwrap_or("30");
                    if let Some((min_s, max_s)) = iv.split_once('-') {
                        ob.insert("hop_interval".into(), json!(format!("{}s", min_s.trim())));
                        ob.insert("hop_interval_max".into(), json!(format!("{}s", max_s.trim())));
                    } else {
                        ob.insert("hop_interval".into(), json!(normalize_duration(Some(iv), "30s")));
                    }
                }
            }
            if let Some(v) = hy.up_mbps { ob.insert("up_mbps".into(), json!(v)); }
            if let Some(v) = hy.down_mbps { ob.insert("down_mbps".into(), json!(v)); }
            if let Some(ref ot) = hy.obfs_type.as_deref().filter(|s| !s.is_empty()) {
                let mut obfs = Map::new();
                obfs.insert("type".into(), json!(ot));
                obfs.insert("password".into(), json!(hy.obfs_password.as_deref().unwrap_or("")));
                if *ot == "gecko" {
                    obfs.insert("min_packet_size".into(), json!(hy.gecko_min_packet_size.unwrap_or(512)));
                    obfs.insert("max_packet_size".into(), json!(hy.gecko_max_packet_size.unwrap_or(1200)));
                }
                ob.insert("obfs".into(), Value::Object(obfs));
            }
            if let Some(v) = hy.idle_timeout { ob.insert("idle_timeout".into(), json!(format!("{v}s"))); }
            if let Some(v) = hy.keep_alive_period { ob.insert("keep_alive_period".into(), json!(format!("{v}s"))); }
            if let Some(v) = hy.stream_recv_win_mb { ob.insert("stream_receive_window".into(), json!(format!("{v} MB"))); }
            if let Some(v) = hy.conn_recv_win_mb { ob.insert("connection_receive_window".into(), json!(format!("{v} MB"))); }
            if hy.disable_mtu_discovery {
                ob.insert("disable_path_mtu_discovery".into(), json!(true));
            }
            if let Some(t) = tls { ob.insert("tls".into(), t); }
        }
        Protocol::Tuic => {
            let tc = node.tuic.as_ref().cloned().unwrap_or_default();
            ob.insert("type".into(), json!("tuic"));
            ob.insert("uuid".into(), json!(node.uuid.as_deref().unwrap_or("")));
            ob.insert("password".into(), json!(node.password.as_deref().unwrap_or("")));
            ob.insert("congestion_control".into(), json!(tc.congestion_control.as_deref().unwrap_or("cubic")));
            ob.insert("udp_relay_mode".into(), json!(tc.udp_relay_mode.as_deref().unwrap_or("native")));
            ob.insert("udp_over_stream".into(), json!(false));
            ob.insert("zero_rtt_handshake".into(), json!(tc.zero_rtt_handshake));
            ob.insert("heartbeat".into(), json!(format!("{}s", tc.heartbeat_secs.unwrap_or(3))));
            if let Some(mut t) = tls {
                let alpn = if tc.alpn.is_empty() { vec!["h3".to_string()] } else { tc.alpn };
                if let Some(obj) = t.as_object_mut() {
                    obj.insert("alpn".into(), json!(alpn));
                }
                ob.insert("tls".into(), t);
            }
        }
        Protocol::Anytls => {
            ob.insert("type".into(), json!("anytls"));
            ob.insert("password".into(), json!(node.password.as_deref().unwrap_or("")));
            ob.insert("idle_session_check_interval".into(), json!("30s"));
            ob.insert("idle_session_timeout".into(), json!("30s"));
            ob.insert("min_idle_session".into(), json!(5));
            if let Some(t) = tls { ob.insert("tls".into(), t); }
        }
        Protocol::Naive => {
            let nv = node.naive.as_ref().cloned().unwrap_or_default();
            ob.insert("type".into(), json!("naive"));
            ob.insert("username".into(), json!(node.username.as_deref().unwrap_or("")));
            ob.insert("password".into(), json!(node.password.as_deref().unwrap_or("")));
            ob.insert("insecure_concurrency".into(), json!(nv.insecure_concurrency));
            if node.uot {
                ob.insert("udp_over_tcp".into(), json!({ "enabled": true, "version": 2 }));
            } else {
                ob.insert("udp_over_tcp".into(), json!(false));
            }
            if let Some(ref ua) = node.user_agent.as_deref().filter(|s| !s.is_empty()) {
                ob.insert("extra_headers".into(), json!({ "User-Agent": ua }));
            }
            ob.insert("quic".into(), json!(nv.quic));
            if nv.quic {
                if let Some(ref cc) = nv.congestion_control {
                    ob.insert("quic_congestion_control".into(), json!(cc));
                }
            }
            if let Some(t) = tls { ob.insert("tls".into(), t); }
        }
        Protocol::Masque => {
            let mq = node.masque.as_ref().cloned().unwrap_or_default();
            if st.flavor == Flavor::Tachyon {
                let profile = mq.profile.as_deref().unwrap_or("cloudflare");
                ob.insert("type".into(), json!("masque"));
                ob.insert("profile".into(), json!(profile));
                ob.insert("vhttp".into(), json!(mq.vhttp.as_deref().unwrap_or("auto")));
                if let Some(ref uri) = mq.uri {
                    ob.insert("uri".into(), json!(uri));
                } else if profile == "cloudflare" {
                    ob.insert("uri".into(), json!("https://cloudflareaccess.com"));
                }
                if let Some(ref pk) = mq.private_key { ob.insert("private_key".into(), json!(pk)); }
                if let Some(ref pubk) = mq.public_key { ob.insert("public_key".into(), json!(pubk)); }
                if let Some(ref ip) = mq.ip { ob.insert("ip".into(), json!(ip)); }
                if let Some(ref ip6) = mq.ipv6 { ob.insert("ipv6".into(), json!(ip6)); }
                ob.insert("mtu".into(), json!(mq.mtu.unwrap_or(1280)));
                if let Some(t) = tls { ob.insert("tls".into(), t); }
            } else {
                ob.insert("type".into(), json!("masque-client"));
                if let Some(ref u) = node.username { ob.insert("username".into(), json!(u)); }
                if let Some(ref p) = node.password { ob.insert("password".into(), json!(p)); }
                if let Some(ref path) = mq.path { ob.insert("path".into(), json!(path)); }
                if !mq.headers.is_empty() {
                    let h: BTreeMap<String, Vec<String>> = mq
                        .headers
                        .iter()
                        .map(|(k, v)| (k.clone(), vec![v.clone()]))
                        .collect();
                    ob.insert("headers".into(), json!(h));
                }
                if let Some(t) = tls { ob.insert("tls".into(), t); }
            }
        }
        Protocol::Socks => {
            ob.insert("type".into(), json!("socks"));
            ob.insert("version".into(), json!("5"));
            if let (Some(u), Some(p)) = (&node.username, &node.password) {
                if !u.is_empty() && !p.is_empty() {
                    ob.insert("username".into(), json!(u));
                    ob.insert("password".into(), json!(p));
                }
            }
            if node.uot {
                ob.insert("udp_over_tcp".into(), json!({ "enabled": true, "version": 2 }));
            }
        }
        Protocol::Http => {
            ob.insert("type".into(), json!("http"));
            if let (Some(u), Some(p)) = (&node.username, &node.password) {
                if !u.is_empty() && !p.is_empty() {
                    ob.insert("username".into(), json!(u));
                    ob.insert("password".into(), json!(p));
                }
            }
            if let Some(t) = tls { ob.insert("tls".into(), t); }
        }
        _ => {
            return Err(CoreError::UnsupportedProtocol {
                core: match st.flavor {
                    Flavor::Tachyon => CoreType::Tachyon,
                    Flavor::SingBox => CoreType::SingBox,
                },
                protocol: format!("{:?}", node.protocol),
            });
        }
    }

    Ok(Value::Object(ob))
}

fn build_domain_resolver(st: &mut BuildState, node: &Node) -> Value {
    let mut server_tag = "direct".to_string();
    if let Some(ref dr) = node.domain_resolver {
        let key = format!("{}|{}", dr.proto, dr.server);
        if !st.extra_dns_servers.contains_key(&key) {
            let tag = format!("dns-node-{}", st.extra_dns_servers.len() + 1);
            let srv = if dr.proto == "https" {
                if let Some(parsed) = parse_doh(&dr.server) {
                    if is_hostname(&parsed.hostname) {
                        st.dns_hostnames.insert(parsed.hostname.clone());
                    }
                    json!({
                        "tag": tag,
                        "type": "https",
                        "server": parsed.hostname,
                        "server_port": parsed.port,
                        "path": parsed.path,
                        "domain_resolver": "direct",
                        "detour": "direct"
                    })
                } else {
                    json!({ "tag": tag, "type": "local" })
                }
            } else {
                let default_port = if matches!(dr.proto.as_str(), "tls" | "quic") { 853 } else { 53 };
                let (h, p) = pw_model::parse_dns_host_port(&dr.server, default_port)
                    .unwrap_or_else(|_| (dr.server.clone(), default_port));
                json!({
                    "tag": tag,
                    "type": dr.proto,
                    "server": h,
                    "server_port": p,
                    "domain_resolver": "direct",
                    "detour": "direct"
                })
            };
            st.extra_dns_servers
                .insert(key.clone(), (srv, vec![node.address.to_ascii_lowercase()]));
        } else if let Some((_, domains)) = st.extra_dns_servers.get_mut(&key) {
            let d = node.address.to_ascii_lowercase();
            if !domains.contains(&d) {
                domains.push(d);
            }
        }
        if let Some((srv, _)) = st.extra_dns_servers.get(&key) {
            if let Some(t) = srv.get("tag").and_then(Value::as_str) {
                server_tag = t.to_string();
            }
        }
    }
    let mut obj = Map::new();
    obj.insert("server".into(), json!(server_tag));
    if let Some(ref strat) = node.domain_strategy.as_deref().filter(|s| !s.is_empty()) {
        obj.insert("strategy".into(), json!(strat));
    }
    Value::Object(obj)
}

fn build_tls(st: &BuildState, node: &Node) -> Option<Value> {
    let implicit = matches!(
        node.protocol,
        Protocol::Hysteria2 | Protocol::Tuic | Protocol::Naive | Protocol::Anytls | Protocol::Masque
    );
    let tls_cfg = match &node.tls {
        Some(t) if t.enabled || implicit => t.clone(),
        _ if implicit => pw_model::TlsConfig {
            enabled: true,
            ..Default::default()
        },
        _ => return None,
    };

    let is_naive = node.protocol == Protocol::Naive;
    let is_masque = node.protocol == Protocol::Masque;
    let allow_frag = !is_naive && !is_masque;

    let mut m = Map::new();
    m.insert("enabled".into(), json!(true));
    m.insert(
        "disable_sni".into(),
        json!(if st.flavor == Flavor::Tachyon && is_naive {
            false
        } else {
            tls_cfg.disable_sni
        }),
    );
    if let Some(ref sni) = tls_cfg.server_name.as_deref().filter(|s| !s.is_empty()) {
        m.insert("server_name".into(), json!(sni));
    }
    m.insert(
        "insecure".into(),
        json!(if st.flavor == Flavor::Tachyon && is_naive {
            false
        } else {
            tls_cfg.insecure
        }),
    );
    if !is_masque && !tls_cfg.alpn.is_empty() {
        m.insert("alpn".into(), json!(tls_cfg.alpn));
    }
    if allow_frag && st.fragment {
        m.insert("fragment".into(), json!(true));
    }
    if allow_frag && st.record_fragment {
        m.insert("record_fragment".into(), json!(true));
    }
    if let Some(ref pem) = tls_cfg.certificate_pem.as_deref().filter(|s| !s.is_empty()) {
        let lines: Vec<&str> = pem.lines().collect();
        m.insert("certificate".into(), json!(lines));
    }
    if !tls_cfg.cipher_suites.is_empty() {
        m.insert("cipher_suites".into(), json!(tls_cfg.cipher_suites));
    }
    if let Some(ref pin) = tls_cfg.pin_sha256.as_deref().filter(|s| !s.is_empty()) {
        m.insert("certificate_sha256".into(), json!([sha256_hex_to_base64(pin)]));
    }
    if !is_masque && (tls_cfg.utls || tls_cfg.reality.is_some()) {
        m.insert(
            "utls".into(),
            json!({
                "enabled": true,
                "fingerprint": tls_cfg.fingerprint.as_deref().unwrap_or("chrome")
            }),
        );
    }
    if !is_masque {
        if let Some(ref r) = tls_cfg.reality {
            let mut ro = Map::new();
            ro.insert("enabled".into(), json!(true));
            ro.insert("public_key".into(), json!(r.public_key));
            if let Some(ref sid) = r.short_id {
                ro.insert("short_id".into(), json!(sid));
            }
            if st.flavor == Flavor::Tachyon && r.support_x25519mlkem768 {
                ro.insert("support_x25519mlkem768".into(), json!(true));
            }
            m.insert("reality".into(), Value::Object(ro));
        }
    }
    if let Some(ref ech) = tls_cfg.ech {
        let mut eo = Map::new();
        eo.insert("enabled".into(), json!(true));
        if let Some(ref qn) = ech.query_server_name.as_deref().filter(|s| !s.is_empty()) {
            eo.insert("query_server_name".into(), json!(qn));
        } else if let Some(ref cfg) = ech.config.as_deref().filter(|s| !s.is_empty()) {
            let lines: Vec<&str> = cfg.lines().collect();
            eo.insert("config".into(), json!(lines));
        }
        m.insert("ech".into(), Value::Object(eo));
    }

    Some(Value::Object(m))
}

fn build_transport(st: &BuildState, node: &Node) -> Option<Value> {
    let tr = node.transport.as_ref()?;
    match tr {
        TransportConfig::Tcp { http_guise, host, path } => {
            if !http_guise {
                return None;
            }
            let mut m = Map::new();
            m.insert("type".into(), json!("http"));
            if !host.is_empty() {
                m.insert("host".into(), json!(host));
            }
            m.insert("path".into(), json!(path.first().map(String::as_str).unwrap_or("/")));
            if let Some(ref ua) = node.user_agent.as_deref().filter(|s| !s.is_empty()) {
                m.insert("headers".into(), json!({ "User-Agent": ua }));
            }
            Some(Value::Object(m))
        }
        TransportConfig::Http { host, path, idle_timeout, ping_timeout } => {
            let mut m = Map::new();
            m.insert("type".into(), json!("http"));
            m.insert("host".into(), json!(host));
            m.insert("path".into(), json!(path.as_deref().unwrap_or("/")));
            if let Some(ref ua) = node.user_agent.as_deref().filter(|s| !s.is_empty()) {
                m.insert("headers".into(), json!({ "User-Agent": ua }));
            }
            if let Some(it) = idle_timeout {
                m.insert("idle_timeout".into(), json!(normalize_duration(Some(it), "15s")));
            }
            if let Some(pt) = ping_timeout {
                m.insert("ping_timeout".into(), json!(normalize_duration(Some(pt), "15s")));
            }
            Some(Value::Object(m))
        }
        TransportConfig::Ws { host, path, max_early_data, early_data_header_name } => {
            let raw_path = path.as_deref().unwrap_or("/");
            let mut final_path = raw_path.to_string();
            let mut ed = *max_early_data;
            let mut eh = early_data_header_name.clone();
            if let Some((base_p, query)) = raw_path.split_once('?') {
                let mut rest = Vec::new();
                for pair in query.split('&') {
                    if let Some((k, v)) = pair.split_once('=') {
                        if k == "ed" {
                            ed = v.parse().ok();
                            continue;
                        } else if k == "eh" {
                            eh = Some(v.to_string());
                            continue;
                        }
                    }
                    rest.push(pair);
                }
                if ed.is_some() {
                    final_path = if rest.is_empty() {
                        base_p.to_string()
                    } else {
                        format!("{base_p}?{}", rest.join("&"))
                    };
                }
            }
            let mut m = Map::new();
            m.insert("type".into(), json!("ws"));
            m.insert("path".into(), json!(final_path));
            let mut headers = Map::new();
            if let Some(ref h) = host.as_deref().filter(|s| !s.is_empty()) {
                headers.insert("Host".into(), json!(h));
            }
            if let Some(ref ua) = node.user_agent.as_deref().filter(|s| !s.is_empty()) {
                headers.insert("User-Agent".into(), json!(ua));
            }
            if !headers.is_empty() {
                m.insert("headers".into(), Value::Object(headers));
            }
            if let Some(ed_v) = ed {
                m.insert("max_early_data".into(), json!(ed_v));
            }
            m.insert(
                "early_data_header_name".into(),
                json!(eh.as_deref().unwrap_or("Sec-WebSocket-Protocol")),
            );
            Some(Value::Object(m))
        }
        TransportConfig::Httpupgrade { host, path } => {
            let mut m = Map::new();
            m.insert("type".into(), json!("httpupgrade"));
            if let Some(h) = host { m.insert("host".into(), json!(h)); }
            m.insert("path".into(), json!(path.as_deref().unwrap_or("/")));
            if let Some(ref ua) = node.user_agent.as_deref().filter(|s| !s.is_empty()) {
                m.insert("headers".into(), json!({ "User-Agent": ua }));
            }
            Some(Value::Object(m))
        }
        TransportConfig::Grpc { service_name, idle_timeout, ping_timeout, permit_without_stream } => {
            let mut m = Map::new();
            m.insert("type".into(), json!("grpc"));
            m.insert("service_name".into(), json!(service_name));
            if let Some(it) = idle_timeout {
                m.insert("idle_timeout".into(), json!(normalize_duration(Some(it), "15s")));
            }
            if let Some(pt) = ping_timeout {
                m.insert("ping_timeout".into(), json!(normalize_duration(Some(pt), "15s")));
            }
            if *permit_without_stream {
                m.insert("permit_without_stream".into(), json!(true));
            }
            Some(Value::Object(m))
        }
        TransportConfig::Quic => Some(json!({ "type": "quic" })),
        TransportConfig::Xhttp {
            host,
            path,
            mode,
            padding_bytes,
            no_grpc_header,
            extra_json,
            xmux,
        } => {
            if st.flavor == Flavor::SingBox {
                return None;
            }
            let mut m = Map::new();
            m.insert("type".into(), json!("xhttp"));
            if let Some(ref h) = host.as_deref().filter(|s| !s.is_empty()) {
                m.insert("host".into(), json!(h));
            }
            m.insert("path".into(), json!(path.as_deref().unwrap_or("/")));
            if let Some(ref md) = mode.as_deref().filter(|s| !s.is_empty()) {
                m.insert("mode".into(), json!(md));
            }
            if let Some(ref ua) = node.user_agent.as_deref().filter(|s| !s.is_empty()) {
                m.insert("headers".into(), json!({ "User-Agent": ua }));
            }
            if let Some(ref pb) = padding_bytes.as_deref().filter(|s| !s.is_empty()) {
                m.insert("x_padding_bytes".into(), json!(pb));
            }
            if *no_grpc_header {
                m.insert("no_grpc_header".into(), json!(true));
            }
            if let Some(ref extra) = extra_json.as_deref().filter(|s| !s.trim().is_empty()) {
                let parsed = serde_json::from_str::<Value>(extra).ok().or_else(|| {
                    base64::engine::general_purpose::STANDARD
                        .decode(extra.trim())
                        .ok()
                        .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
                });
                if let Some(val @ Value::Object(_)) = parsed {
                    m.insert("extra".into(), val);
                }
            }
            if let Some(xm) = xmux {
                let mut xo = Map::new();
                if let Some(ref v) = xm.max_concurrency.as_deref().filter(|s| !s.is_empty()) {
                    insert_int_or_str(&mut xo, "max_concurrency", Some(v));
                } else if let Some(ref v) = xm.max_connections.as_deref().filter(|s| !s.is_empty()) {
                    insert_int_or_str(&mut xo, "max_connections", Some(v));
                }
                insert_int_or_str(&mut xo, "c_max_reuse_times", xm.c_max_reuse_times.as_deref());
                insert_int_or_str(&mut xo, "h_max_request_times", xm.h_max_request_times.as_deref());
                insert_int_or_str(&mut xo, "h_max_reusable_secs", xm.h_max_reusable_secs.as_deref());
                if let Some(kp) = xm.h_keep_alive_period {
                    xo.insert("h_keep_alive_period".into(), json!(kp));
                }
                if !xo.is_empty() {
                    m.insert("xmux".into(), Value::Object(xo));
                }
            }
            Some(Value::Object(m))
        }
    }
}

fn build_mux(node: &Node) -> Option<Value> {
    let m = node.mux.as_ref()?;
    if !m.enabled || matches!(node.transport, Some(TransportConfig::Xhttp { .. })) {
        return None;
    }
    Some(json!({
        "enabled": true,
        "protocol": m.protocol.as_deref().unwrap_or("h2mux"),
        "max_connections": if m.brutal { 1 } else { m.max_connections.max(1) },
        "padding": m.padding,
        "brutal": {
            "enabled": m.brutal,
            "up_mbps": m.brutal_up_mbps.max(1),
            "down_mbps": m.brutal_down_mbps.max(1)
        }
    }))
}

fn emit_shunt_rule(
    st: &mut BuildState,
    rule: &ShuntRule,
    outbound_tag: &str,
    fakedns: bool,
    req: &CoreRunRequest,
) {
    let mut r = Map::new();
    if outbound_tag == "block" {
        r.insert("action".into(), json!("reject"));
    } else {
        r.insert("action".into(), json!("route"));
        r.insert("outbound".into(), json!(outbound_tag));
    }

    if !rule.protocol.is_empty() {
        r.insert("protocol".into(), json!(rule.protocol));
    }

    if !rule.inbound.is_empty() {
        let mut ibs = Vec::new();
        for ib in &rule.inbound {
            if ib.contains("tproxy") && req.redir_port.is_some() {
                if st.flavor == Flavor::SingBox && req.tcp_proxy_way == TcpProxyWay::Redirect {
                    ibs.push("redirect_tcp");
                    ibs.push("tproxy_udp");
                } else {
                    ibs.push("tproxy");
                }
            }
            if ib.contains("socks") && req.local_socks_port.is_some() {
                ibs.push("socks-in");
            }
        }
        if !ibs.is_empty() {
            r.insert("inbound".into(), json!(ibs));
        }
    }

    if let Some(ref net) = rule.network {
        let nets: Vec<&str> = net.split(',').map(str::trim).filter(|s| !s.is_empty()).collect();
        if !nets.is_empty() {
            r.insert("network".into(), json!(nets));
        }
    }

    if !rule.source.is_empty() {
        let mut src_cidrs = Vec::new();
        let mut src_priv = false;
        for s in &rule.source {
            if s == "geoip:private" {
                src_priv = true;
            } else {
                src_cidrs.push(s.clone());
            }
        }
        if src_priv {
            r.insert("source_ip_is_private".into(), json!(true));
        }
        if !src_cidrs.is_empty() {
            r.insert("source_ip_cidr".into(), json!(src_cidrs));
        }
        if src_priv || !src_cidrs.is_empty() {
            r.insert("rule_set_ip_cidr_match_source".into(), json!(true));
        }
    }

    if let Some(ref port_str) = rule.port {
        let mut ports = Vec::new();
        let mut ranges = Vec::new();
        for item in port_str.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            if let Ok(p) = item.parse::<u16>() {
                ports.push(p);
            } else {
                ranges.push(item.to_string());
            }
        }
        if !ports.is_empty() { r.insert("port".into(), json!(ports)); }
        if !ranges.is_empty() { r.insert("port_range".into(), json!(ranges)); }
    }

    let mut rule_set_tags = Vec::new();

    if !rule.domain_list.is_empty() {
        let mut d_full = Vec::new();
        let mut d_suffix = Vec::new();
        let mut d_keyword = Vec::new();
        let mut d_regex = Vec::new();
        let mut d_rs = Vec::new();

        for raw in &rule.domain_list {
            let w = raw.trim();
            if w.is_empty() || w.starts_with('#') {
                continue;
            }
            if let Some(tag) = w.strip_prefix("geosite:") {
                st.geosite_tags.insert(tag.to_string());
                let rs_tag = format!("geosite-{tag}");
                let path = format!("{}/{rs_tag}.srs", st.srs_cache_dir);
                st.rule_sets.entry(rs_tag.clone()).or_insert_with(|| {
                    json!({ "type": "local", "tag": rs_tag, "format": "binary", "path": path })
                });
                rule_set_tags.push(rs_tag.clone());
                d_rs.push(rs_tag);
            } else if let Some(rx) = w.strip_prefix("regexp:") {
                d_regex.push(rx.to_string());
            } else if let Some(full) = w.strip_prefix("full:") {
                d_full.push(full.to_string());
            } else if let Some(dom) = w.strip_prefix("domain:") {
                d_suffix.push(dom.to_string());
            } else if let Some(rest) = w.strip_prefix("rule-set:").or_else(|| w.strip_prefix("rs:")) {
                if let Some((rs_tag, rs_val)) = parse_custom_rule_set(rest) {
                    st.rule_sets.entry(rs_tag.clone()).or_insert(rs_val);
                    rule_set_tags.push(rs_tag.clone());
                    d_rs.push(rs_tag);
                }
            } else {
                d_keyword.push(w.to_string());
            }
        }

        if !d_full.is_empty() { r.insert("domain".into(), json!(d_full)); }
        if !d_suffix.is_empty() { r.insert("domain_suffix".into(), json!(d_suffix)); }
        if !d_keyword.is_empty() { r.insert("domain_keyword".into(), json!(d_keyword)); }
        if !d_regex.is_empty() { r.insert("domain_regex".into(), json!(d_regex)); }

        if !d_full.is_empty()
            || !d_suffix.is_empty()
            || !d_keyword.is_empty()
            || !d_regex.is_empty()
            || !d_rs.is_empty()
        {
            st.dns_domain_rules.push(DnsDomainRule {
                shunt_tag: rule.id.clone(),
                outbound_tag: outbound_tag.to_string(),
                domain: d_full,
                domain_suffix: d_suffix,
                domain_keyword: d_keyword,
                domain_regex: d_regex,
                rule_set: d_rs,
                fakedns,
                invert: rule.invert,
            });
        }
    }

    if !rule.ip_list.is_empty() {
        let mut ip_cidrs = Vec::new();
        let mut ip_priv = false;
        for raw in &rule.ip_list {
            let w = raw.trim();
            if w.is_empty() || w.starts_with('#') {
                continue;
            }
            if let Some(tag) = w.strip_prefix("geoip:") {
                if tag == "private" {
                    ip_priv = true;
                } else {
                    st.geoip_tags.insert(tag.to_string());
                    let rs_tag = format!("geoip-{tag}");
                    let path = format!("{}/{rs_tag}.srs", st.srs_cache_dir);
                    st.rule_sets.entry(rs_tag.clone()).or_insert_with(|| {
                        json!({ "type": "local", "tag": rs_tag, "format": "binary", "path": path })
                    });
                    rule_set_tags.push(rs_tag);
                }
            } else if let Some(rest) = w.strip_prefix("rule-set:").or_else(|| w.strip_prefix("rs:")) {
                if let Some((rs_tag, rs_val)) = parse_custom_rule_set(rest) {
                    st.rule_sets.entry(rs_tag.clone()).or_insert(rs_val);
                    rule_set_tags.push(rs_tag);
                }
            } else {
                ip_cidrs.push(w.to_string());
            }
        }
        if ip_priv { r.insert("ip_is_private".into(), json!(true)); }
        if !ip_cidrs.is_empty() { r.insert("ip_cidr".into(), json!(ip_cidrs)); }
    }

    if !rule_set_tags.is_empty() {
        r.insert("rule_set".into(), json!(rule_set_tags));
    }
    if rule.invert {
        r.insert("invert".into(), json!(true));
    }
    st.route_rules.push(Value::Object(r));
}

fn parse_custom_rule_set(spec: &str) -> Option<(String, Value)> {
    let (kind, rest) = if let Some(p) = spec.strip_prefix("local:") {
        ("local", p)
    } else if let Some(u) = spec.strip_prefix("remote:") {
        ("remote", u)
    } else {
        return None;
    };
    let filename = rest.rsplit('/').next()?;
    let (stem, ext) = filename.rsplit_once('.')?;
    let format = match ext {
        "srs" => "binary",
        "json" => "source",
        "trs" | "tsr" => "trs",
        _ => return None,
    };
    let tag = format!("rs_{stem}");
    let val = if kind == "local" {
        json!({ "type": "local", "tag": tag, "format": format, "path": rest })
    } else {
        json!({
            "type": "remote",
            "tag": tag,
            "format": format,
            "url": rest,
            "http_client": "remote_http_client"
        })
    };
    Some((tag, val))
}

fn build_proto_config(req: &ProtoProxyRequest) -> Result<String, CoreError> {
    let mut inbounds = Vec::new();
    if let Some(port) = req.local_socks_port {
        let mut ib = Map::new();
        ib.insert("type".into(), json!("socks"));
        ib.insert("tag".into(), json!("socks-in"));
        ib.insert(
            "listen".into(),
            json!(req.local_socks_address.as_deref().unwrap_or("0.0.0.0")),
        );
        ib.insert("listen_port".into(), json!(port));
        if let (Some(u), Some(p)) = (&req.local_socks_username, &req.local_socks_password) {
            if !u.is_empty() && !p.is_empty() {
                ib.insert("users".into(), json!([{ "username": u, "password": p }]));
            }
        }
        inbounds.push(Value::Object(ib));
    }
    if let Some(port) = req.local_http_port {
        let mut ib = Map::new();
        ib.insert("type".into(), json!("http"));
        ib.insert("tag".into(), json!("http-in"));
        ib.insert(
            "listen".into(),
            json!(req.local_http_address.as_deref().unwrap_or("0.0.0.0")),
        );
        ib.insert("listen_port".into(), json!(port));
        if let (Some(u), Some(p)) = (&req.local_http_username, &req.local_http_password) {
            if !u.is_empty() && !p.is_empty() {
                ib.insert("users".into(), json!([{ "username": u, "password": p }]));
            }
        }
        inbounds.push(Value::Object(ib));
    }

    let mut ob = Map::new();
    ob.insert("type".into(), json!(req.server_proto));
    ob.insert("tag".into(), json!("out"));
    ob.insert("server".into(), json!(req.server_address));
    ob.insert("server_port".into(), json!(req.server_port));
    if let (Some(u), Some(p)) = (&req.server_username, &req.server_password) {
        if !u.is_empty() && !p.is_empty() {
            ob.insert("username".into(), json!(u));
            ob.insert("password".into(), json!(p));
        }
    }

    let cfg = json!({
        "log": { "disabled": true, "level": "warn", "timestamp": true },
        "inbounds": inbounds,
        "outbounds": [Value::Object(ob)]
    });
    Ok(serde_json::to_string_pretty(&cfg)?)
}

fn insert_int_or_str(m: &mut Map<String, Value>, key: &str, val: Option<&str>) {
    let Some(v) = val.map(str::trim).filter(|s| !s.is_empty()) else {
        return;
    };
    if let Ok(n) = v.parse::<u64>() {
        m.insert(key.into(), json!(n));
    } else {
        m.insert(key.into(), json!(v));
    }
}

fn map_dns_strategy(s: &str) -> &'static str {
    match s {
        "UseIPv4" => "ipv4_only",
        "UseIPv6" => "ipv6_only",
        _ => "prefer_ipv6",
    }
}

fn blocked_query_type(strategy: &str) -> Option<&'static str> {
    match strategy {
        "ipv4_only" => Some("AAAA"),
        "ipv6_only" => Some("A"),
        _ => None,
    }
}

fn allowed_query_types(strategy: &str) -> Vec<&'static str> {
    match strategy {
        "ipv4_only" => vec!["A"],
        "ipv6_only" => vec!["AAAA"],
        _ => vec!["A", "AAAA"],
    }
}
