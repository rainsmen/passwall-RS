use crate::supervisor::Supervisor;
use pw_model::{AclRule, GlobalConfig, Node, ShuntRule, SocksService, Subscription, uci};
use pw_sub::component::{check_component_update, curl_get, list_components, update_component};
use pw_sub::rules::update_rule;
use pw_sub::tester::{parse_curl_metrics, tcp_ping_nodes, url_test_node};
use pw_sub::uri::{InstalledCores, parse_subscription_payload};
use serde_json::{Value, json};
use std::path::Path;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::Mutex;

pub type SharedSup = Arc<Mutex<Supervisor>>;

pub async fn serve_unix(socket_path: &Path, sup: SharedSup) -> std::io::Result<()> {
    if let Some(parent) = socket_path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let _ = std::fs::remove_file(socket_path);
    let listener = UnixListener::bind(socket_path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(socket_path, std::fs::Permissions::from_mode(0o660));
    }

    loop {
        let (stream, _) = listener.accept().await?;
        let sup_clone = sup.clone();
        tokio::spawn(async move {
            let _ = handle_conn(stream, sup_clone).await;
        });
    }
}

async fn handle_conn(mut stream: UnixStream, sup: SharedSup) -> std::io::Result<()> {
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];
    let header_end;
    loop {
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = find_subslice(&buf, b"\r\n\r\n") {
            header_end = pos + 4;
            break;
        }
        if buf.len() > 64 * 1024 {
            return Ok(());
        }
    }

    let head = String::from_utf8_lossy(&buf[..header_end]);
    let mut lines = head.lines();
    let req_line = lines.next().unwrap_or("");
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("GET").to_string();
    let path = parts.next().unwrap_or("/").split('?').next().unwrap_or("/").to_string();

    let mut content_len: usize = 0;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("content-length") {
                content_len = v.trim().parse().unwrap_or(0);
            }
        }
    }
    if content_len > 4 * 1024 * 1024 {
        write_json(&mut stream, 413, &json!({"error": "payload too large"})).await?;
        return Ok(());
    }
    while buf.len() < header_end + content_len {
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
    }
    let body = &buf[header_end..buf.len().min(header_end + content_len)];

    let (status, resp) = dispatch(&method, &path, body, sup).await;
    write_json(&mut stream, status, &resp).await
}

async fn dispatch(method: &str, path: &str, body: &[u8], sup: SharedSup) -> (u16, Value) {
    match (method, path) {
        ("GET", "/api/v1/status") => {
            let s = sup.lock().await;
            (200, json!(s.status()))
        }
        ("POST", "/api/v1/service/start") | ("POST", "/api/v1/service/restart") | ("POST", "/api/v1/service/reload") => {
            let mut s = sup.lock().await;
            match s.start() {
                Ok(st) => (200, json!({ "ok": true, "status": st })),
                Err(e) => (409, json!({ "ok": false, "error": e })),
            }
        }
        ("POST", "/api/v1/service/stop") => {
            let mut s = sup.lock().await;
            s.stop();
            (200, json!({ "ok": true, "status": s.status() }))
        }
        ("GET", "/api/v1/config") => {
            let s = sup.lock().await;
            match s.store.load_config() {
                Ok(c) => (200, json!(c)),
                Err(e) => (500, json!({ "error": e.to_string() })),
            }
        }
        ("PUT", "/api/v1/config") => {
            let cfg: GlobalConfig = match serde_json::from_slice(body) {
                Ok(c) => c,
                Err(e) => return (400, json!({ "error": e.to_string() })),
            };
            let s = sup.lock().await;
            match s.store.save_config(&cfg) {
                Ok(()) => (200, json!({ "ok": true })),
                Err(e) => (500, json!({ "error": e.to_string() })),
            }
        }
        ("GET", "/api/v1/nodes") => {
            let s = sup.lock().await;
            match s.store.load_nodes() {
                Ok(n) => (200, json!(n)),
                Err(e) => (500, json!({ "error": e.to_string() })),
            }
        }
        ("POST", "/api/v1/nodes") => {
            let mut node: Node = match serde_json::from_slice(body) {
                Ok(n) => n,
                Err(e) => return (400, json!({ "error": e.to_string() })),
            };
            let s = sup.lock().await;
            let mut nodes = s.store.load_nodes().unwrap_or_default();
            if node.id.is_empty() {
                node.id = format!("n_{}", nodes.len() + 1);
            }
            nodes.retain(|n| n.id != node.id);
            let id = node.id.clone();
            nodes.push(node);
            match s.store.save_nodes(&nodes) {
                Ok(()) => (200, json!({ "ok": true, "id": id })),
                Err(e) => (500, json!({ "error": e.to_string() })),
            }
        }
        ("POST", "/api/v1/nodes/import-uri") => {
            let v: Value = serde_json::from_slice(body).unwrap_or_default();
            let raw = v.get("links").and_then(Value::as_str).unwrap_or("");
            let group = v.get("group").and_then(Value::as_str).unwrap_or("");
            let s = sup.lock().await;
            let cfg = s.store.load_config().unwrap_or_default();
            let cores = detect_installed_cores(&cfg);
            let parsed = parse_subscription_payload(raw, group, 1, &cfg.subscribe, None, &cores);
            let count = parsed.len();
            let mut nodes = s.store.load_nodes().unwrap_or_default();
            for p in parsed {
                nodes.retain(|n| n.id != p.id);
                nodes.push(p);
            }
            match s.store.save_nodes(&nodes) {
                Ok(()) => (200, json!({ "ok": true, "imported": count })),
                Err(e) => (500, json!({ "error": e.to_string() })),
            }
        }
        ("GET", "/api/v1/shunt-rules") => {
            let s = sup.lock().await;
            (200, json!(s.store.load_shunt_rules().unwrap_or_default()))
        }
        ("PUT", "/api/v1/shunt-rules") => {
            let rules: Vec<ShuntRule> = match serde_json::from_slice(body) {
                Ok(r) => r,
                Err(e) => return (400, json!({ "error": e.to_string() })),
            };
            let s = sup.lock().await;
            match s.store.save_shunt_rules(&rules) {
                Ok(()) => (200, json!({ "ok": true })),
                Err(e) => (500, json!({ "error": e.to_string() })),
            }
        }
        ("GET", "/api/v1/acls") => {
            let s = sup.lock().await;
            (200, json!(s.store.load_acls().unwrap_or_default()))
        }
        ("PUT", "/api/v1/acls") => {
            let acls: Vec<AclRule> = match serde_json::from_slice(body) {
                Ok(a) => a,
                Err(e) => return (400, json!({ "error": e.to_string() })),
            };
            let s = sup.lock().await;
            match s.store.save_acls(&acls) {
                Ok(()) => (200, json!({ "ok": true })),
                Err(e) => (500, json!({ "error": e.to_string() })),
            }
        }
        ("GET", "/api/v1/socks") => {
            let s = sup.lock().await;
            (200, json!(s.store.load_socks().unwrap_or_default()))
        }
        ("PUT", "/api/v1/socks") => {
            let socks: Vec<SocksService> = match serde_json::from_slice(body) {
                Ok(v) => v,
                Err(e) => return (400, json!({ "error": e.to_string() })),
            };
            let s = sup.lock().await;
            match s.store.save_socks(&socks) {
                Ok(()) => (200, json!({ "ok": true })),
                Err(e) => (500, json!({ "error": e.to_string() })),
            }
        }
        ("GET", "/api/v1/subscriptions") => {
            let s = sup.lock().await;
            (200, json!(s.store.load_subscriptions().unwrap_or_default()))
        }
        ("PUT", "/api/v1/subscriptions") => {
            let subs: Vec<Subscription> = match serde_json::from_slice(body) {
                Ok(v) => v,
                Err(e) => return (400, json!({ "error": e.to_string() })),
            };
            let s = sup.lock().await;
            match s.store.save_subscriptions(&subs) {
                Ok(()) => (200, json!({ "ok": true })),
                Err(e) => (500, json!({ "error": e.to_string() })),
            }
        }
        ("POST", "/api/v1/subscriptions/sync") => {
            let v: Value = serde_json::from_slice(body).unwrap_or_default();
            let target_id = v.get("id").and_then(Value::as_str).map(str::to_string);
            let (cfg, subs, mut nodes) = {
                let s = sup.lock().await;
                (
                    s.store.load_config().unwrap_or_default(),
                    s.store.load_subscriptions().unwrap_or_default(),
                    s.store.load_nodes().unwrap_or_default(),
                )
            };
            let cores = detect_installed_cores(&cfg);
            let fetched = tokio::task::spawn_blocking(move || {
                let mut total = 0usize;
                for sub in &subs {
                    if target_id.as_deref().is_some_and(|tid| tid != sub.id) {
                        continue;
                    }
                    if let Ok(raw) = curl_get(&sub.url, &cfg.apps.gh_proxy_url) {
                        let parsed = parse_subscription_payload(
                            &raw,
                            &sub.remark,
                            2,
                            &cfg.subscribe,
                            Some(sub),
                            &cores,
                        );
                        if !parsed.is_empty() {
                            nodes.retain(|n| {
                                !(n.add_mode == 2 && n.group.eq_ignore_ascii_case(&sub.remark))
                            });
                            total += parsed.len();
                            nodes.extend(parsed);
                        }
                    }
                }
                (nodes, total)
            })
            .await;
            let (nodes, total) = match fetched {
                Ok(pair) => pair,
                Err(e) => return (500, json!({ "ok": false, "error": e.to_string() })),
            };
            let s = sup.lock().await;
            match s.store.save_nodes(&nodes) {
                Ok(()) => (200, json!({ "ok": true, "synced_nodes": total })),
                Err(e) => (500, json!({ "error": e.to_string() })),
            }
        }
        ("POST", "/api/v1/rules/update") => {
            let v: Value = serde_json::from_slice(body).unwrap_or_default();
            let target = v
                .get("target")
                .and_then(Value::as_str)
                .unwrap_or("gfwlist")
                .to_string();
            let cfg = { sup.lock().await.store.load_config().unwrap_or_default() };
            let res = tokio::task::spawn_blocking(move || {
                update_rule(&target, &cfg.rules, &cfg.apps.gh_proxy_url)
            })
            .await;
            match res {
                Ok(Ok(dest)) => (200, json!({ "ok": true, "path": dest })),
                Ok(Err(e)) => (500, json!({ "ok": false, "error": e.to_string() })),
                Err(e) => (500, json!({ "ok": false, "error": e.to_string() })),
            }
        }
        ("POST", "/api/v1/test/ping") => {
            let v: Value = serde_json::from_slice(body).unwrap_or_default();
            let ids: Option<Vec<String>> = v
                .get("ids")
                .and_then(Value::as_array)
                .map(|arr| arr.iter().filter_map(|x| x.as_str().map(str::to_string)).collect());
            let nodes: Vec<Node> = {
                let s = sup.lock().await;
                let all = s.store.load_nodes().unwrap_or_default();
                match ids {
                    Some(list) => all.into_iter().filter(|n| list.contains(&n.id) && !n.protocol.is_special()).collect(),
                    None => all.into_iter().filter(|n| !n.protocol.is_special()).collect(),
                }
            };
            let results = tcp_ping_nodes(&nodes, 3000).await;
            (200, json!({ "ok": true, "results": results }))
        }
        ("POST", "/api/v1/test/url") => {
            let v: Value = serde_json::from_slice(body).unwrap_or_default();
            let node_id = v.get("id").and_then(Value::as_str).unwrap_or("").to_string();
            let snap = { sup.lock().await.store.load_snapshot().unwrap_or_default() };
            let probe = snap.config.runtime.url_test_url.clone();
            let res = url_test_node(&snap, &node_id, &probe).await;
            (200, json!({ "ok": res.ok, "result": res }))
        }
        ("POST", "/api/v1/test/sites") => {
            let v: Value = serde_json::from_slice(body).unwrap_or_default();
            let only = v.get("site").and_then(Value::as_str).map(str::to_string);
            let res = tokio::task::spawn_blocking(move || probe_sites(only.as_deref())).await;
            match res {
                Ok(list) => (200, json!({ "ok": true, "results": list })),
                Err(e) => (500, json!({ "ok": false, "error": e.to_string() })),
            }
        }
        ("GET", "/api/v1/rule-lists") => {
            let cfg = { sup.lock().await.store.load_config().unwrap_or_default() };
            let rules_dir = std::path::PathBuf::from(&cfg.rules.rules_dir);
            let mut map = serde_json::Map::new();
            for key in ["direct_host", "direct_ip", "proxy_host", "proxy_ip", "block_host", "block_ip"] {
                let text = read_rule_list_text(&rules_dir, key);
                map.insert(key.into(), Value::String(text));
            }
            (200, Value::Object(map))
        }
        ("PUT", "/api/v1/rule-lists") => {
            let v: Value = match serde_json::from_slice(body) {
                Ok(v) => v,
                Err(e) => return (400, json!({ "error": e.to_string() })),
            };
            let cfg = { sup.lock().await.store.load_config().unwrap_or_default() };
            let rules_dir = std::path::PathBuf::from(&cfg.rules.rules_dir);
            if let Err(e) = std::fs::create_dir_all(&rules_dir) {
                return (500, json!({ "ok": false, "error": e.to_string() }));
            }
            for key in ["direct_host", "direct_ip", "proxy_host", "proxy_ip", "block_host", "block_ip"] {
                if let Some(txt) = v.get(key).and_then(Value::as_str) {
                    let normalized = txt.replace("\r\n", "\n");
                    if let Err(e) = std::fs::write(rules_dir.join(key), normalized) {
                        return (500, json!({ "ok": false, "error": e.to_string() }));
                    }
                }
            }
            (200, json!({ "ok": true }))
        }
        ("GET", "/api/v1/lan-clients") => {
            (200, json!(list_lan_clients()))
        }
        ("GET", "/api/v1/components") => {
            let cfg = { sup.lock().await.store.load_config().unwrap_or_default() };
            match tokio::task::spawn_blocking(move || list_components(&cfg.apps)).await {
                Ok(list) => (200, json!(list)),
                Err(e) => (500, json!({ "ok": false, "error": e.to_string() })),
            }
        }
        ("POST", "/api/v1/components/check") => {
            let v: Value = serde_json::from_slice(body).unwrap_or_default();
            let comp = v
                .get("component")
                .and_then(Value::as_str)
                .unwrap_or("tachyon")
                .to_string();
            let cfg = { sup.lock().await.store.load_config().unwrap_or_default() };
            match tokio::task::spawn_blocking(move || check_component_update(&comp, &cfg.apps)).await {
                Ok(Ok(res)) => (200, json!({ "ok": true, "data": res })),
                Ok(Err(e)) => (500, json!({ "ok": false, "error": e.to_string() })),
                Err(e) => (500, json!({ "ok": false, "error": e.to_string() })),
            }
        }
        ("POST", "/api/v1/components/update") => {
            let v: Value = serde_json::from_slice(body).unwrap_or_default();
            let comp = v
                .get("component")
                .and_then(Value::as_str)
                .unwrap_or("tachyon")
                .to_string();
            let cfg = { sup.lock().await.store.load_config().unwrap_or_default() };
            match tokio::task::spawn_blocking(move || update_component(&comp, &cfg.apps)).await {
                Ok(Ok(res)) => (200, json!({ "ok": true, "data": res })),
                Ok(Err(e)) => (500, json!({ "ok": false, "error": e.to_string() })),
                Err(e) => (500, json!({ "ok": false, "error": e.to_string() })),
            }
        }
        ("POST", "/api/v1/import-uci") => {
            let v: Value = serde_json::from_slice(body).unwrap_or_default();
            let uci_path = v.get("path").and_then(Value::as_str).unwrap_or("/etc/config/passwall");
            match std::fs::read_to_string(uci_path).map_err(|e| e.to_string()).and_then(|t| uci::import_uci_str(&t).map_err(|e| e.to_string())) {
                Ok(snap) => {
                    let s = sup.lock().await;
                    match s.store.save_snapshot(&snap) {
                        Ok(()) => (200, json!({
                            "ok": true,
                            "nodes": snap.nodes.len(),
                            "shunt_rules": snap.shunt_rules.len(),
                            "acls": snap.acls.len(),
                            "socks": snap.socks.len(),
                            "subscriptions": snap.subscriptions.len()
                        })),
                        Err(e) => (500, json!({ "ok": false, "error": e.to_string() })),
                    }
                }
                Err(e) => (400, json!({ "ok": false, "error": e })),
            }
        }
        ("GET", "/api/v1/logs") => {
            let s = sup.lock().await;
            (200, json!({ "logs": s.read_logs(300) }))
        }
        ("DELETE", "/api/v1/logs") => {
            let s = sup.lock().await;
            s.clear_logs();
            (200, json!({ "ok": true }))
        }
        ("DELETE", p) if p.starts_with("/api/v1/nodes/") => {
            let id = &p["/api/v1/nodes/".len()..];
            let s = sup.lock().await;
            let mut nodes = s.store.load_nodes().unwrap_or_default();
            let before = nodes.len();
            nodes.retain(|n| n.id != id);
            match s.store.save_nodes(&nodes) {
                Ok(()) => (200, json!({ "ok": true, "deleted": before - nodes.len() })),
                Err(e) => (500, json!({ "error": e.to_string() })),
            }
        }
        ("PUT", p) if p.starts_with("/api/v1/nodes/") => {
            let id = &p["/api/v1/nodes/".len()..];
            let mut node: Node = match serde_json::from_slice(body) {
                Ok(n) => n,
                Err(e) => return (400, json!({ "error": e.to_string() })),
            };
            node.id = id.to_string();
            let s = sup.lock().await;
            let mut nodes = s.store.load_nodes().unwrap_or_default();
            if let Some(existing) = nodes.iter_mut().find(|n| n.id == id) {
                *existing = node;
            } else {
                nodes.push(node);
            }
            match s.store.save_nodes(&nodes) {
                Ok(()) => (200, json!({ "ok": true })),
                Err(e) => (500, json!({ "error": e.to_string() })),
            }
        }
        _ => (404, json!({ "error": format!("not found: {method} {path}") })),
    }
}

fn detect_installed_cores(cfg: &GlobalConfig) -> InstalledCores {
    InstalledCores {
        has_tachyon: Path::new(&cfg.apps.tachyon_file).exists(),
        has_singbox: Path::new(&cfg.apps.sing_box_file).exists(),
        has_xray: Path::new(&cfg.apps.xray_file).exists(),
    }
}

fn read_rule_list_text(rules_dir: &Path, name: &str) -> String {
    let primary = rules_dir.join(name);
    if primary.exists() {
        return std::fs::read_to_string(&primary).unwrap_or_default();
    }
    for fallback in [Path::new("/etc/passwall/rules"), Path::new("/usr/share/passwall/rules")] {
        let p = fallback.join(name);
        if p.exists() {
            return std::fs::read_to_string(&p).unwrap_or_default();
        }
    }
    String::new()
}

fn probe_sites(only: Option<&str>) -> Vec<Value> {
    let sites = [
        ("baidu", "Baidu", "https://www.baidu.com"),
        ("google", "Google", "https://www.google.com/generate_204"),
        ("github", "GitHub", "https://github.com"),
        ("youtube", "YouTube", "https://www.youtube.com/generate_204"),
    ];
    let mut handles = Vec::new();
    for (id, name, url) in sites {
        if only.is_some_and(|o| o != id) {
            continue;
        }
        handles.push(std::thread::spawn(move || {
            let out = std::process::Command::new("curl")
                .args([
                    "-I",
                    "-s",
                    "-k",
                    "-o",
                    "/dev/null",
                    "-A",
                    "Mozilla/5.0",
                    "--connect-timeout",
                    "3",
                    "--max-time",
                    "5",
                    "-w",
                    "%{http_code}:%{time_pretransfer}:%{time_starttransfer}",
                    url,
                ])
                .output();
            match out {
                Ok(o) if o.status.success() => {
                    let text = String::from_utf8_lossy(&o.stdout);
                    let (code, rtt_ms, handshake_ms) = parse_curl_metrics(&text);
                    let ok = (200..600).contains(&code) && rtt_ms.is_some();
                    json!({
                        "id": id,
                        "name": name,
                        "ok": ok,
                        "status_code": code,
                        "rtt_ms": rtt_ms.unwrap_or(0),
                        "handshake_ms": handshake_ms.unwrap_or(0)
                    })
                }
                _ => json!({ "id": id, "name": name, "ok": false, "status_code": 0, "rtt_ms": 0, "handshake_ms": 0 }),
            }
        }));
    }
    handles.into_iter().filter_map(|h| h.join().ok()).collect()
}

fn list_lan_clients() -> Vec<Value> {
    use std::collections::BTreeMap;
    // ip -> (mac, hostname)
    let mut map: BTreeMap<String, (String, String)> = BTreeMap::new();
    if let Ok(text) = std::fs::read_to_string("/tmp/dhcp.leases") {
        for line in text.lines() {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() >= 4 {
                let mac = cols[1].to_ascii_lowercase();
                let ip = cols[2].to_string();
                let host = if cols[3] == "*" { String::new() } else { cols[3].to_string() };
                map.insert(ip, (mac, host));
            }
        }
    }
    if let Ok(text) = std::fs::read_to_string("/proc/net/arp") {
        for line in text.lines().skip(1) {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() >= 4 {
                let ip = cols[0].to_string();
                let flags = cols[2];
                let mac = cols[3].to_ascii_lowercase();
                if flags == "0x0" || mac == "00:00:00:00:00:00" {
                    continue;
                }
                map.entry(ip).or_insert((mac, String::new()));
            }
        }
    }
    map.into_iter()
        .map(|(ip, (mac, hostname))| json!({ "ip": ip, "mac": mac, "hostname": hostname }))
        .collect()
}

async fn write_json(stream: &mut UnixStream, code: u16, body: &Value) -> std::io::Result<()> {
    let text = serde_json::to_string(body).unwrap_or_else(|_| "{}".into());
    let reason = match code {
        200 => "OK",
        400 => "Bad Request",
        404 => "Not Found",
        409 => "Conflict",
        413 => "Payload Too Large",
        _ => "Internal Server Error",
    };
    let resp = format!(
        "HTTP/1.1 {code} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{text}",
        text.len()
    );
    stream.write_all(resp.as_bytes()).await?;
    stream.flush().await
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// Client helper: send an HTTP/1.1 JSON request over the daemon Unix socket.
pub async fn unix_request(
    socket_path: &Path,
    method: &str,
    path: &str,
    body: Option<&str>,
) -> Result<String, String> {
    let mut stream = UnixStream::connect(socket_path)
        .await
        .map_err(|e| format!("connect {} failed: {e}", socket_path.display()))?;
    let payload = body.unwrap_or("");
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
        payload.len()
    );
    stream.write_all(req.as_bytes()).await.map_err(|e| e.to_string())?;
    let mut resp = Vec::new();
    stream.read_to_end(&mut resp).await.map_err(|e| e.to_string())?;
    if let Some(pos) = find_subslice(&resp, b"\r\n\r\n") {
        Ok(String::from_utf8_lossy(&resp[pos + 4..]).into_owned())
    } else {
        Ok(String::from_utf8_lossy(&resp).into_owned())
    }
}
