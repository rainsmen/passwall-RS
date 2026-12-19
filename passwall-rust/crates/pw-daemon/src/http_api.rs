use crate::supervisor::Supervisor;
use pw_model::{
    AclRule, GlobalConfig, Node, ShuntRule, SocksService, Subscription, find_node_references,
    store::content_revision_hex, uci, validate_nodes_graph,
};
use pw_sub::component::{
    MAX_SUBSCRIPTION_BYTES, check_component_update_with_proxy, curl_get_with_opts, list_components,
    update_component_with_proxy,
};
use pw_sub::rules::update_rule_with_opts;
use pw_sub::tester::{parse_curl_metrics, tcp_ping_nodes, url_test_node};
use pw_sub::uri::{
    InstalledCores, merge_subscription_nodes_with_diff, parse_subscription_payload_bounded,
};
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};

pub type SharedSup = Arc<Supervisor>;

static MANUAL_ID_SEQ: AtomicU64 = AtomicU64::new(1);
static SYNC_TASK_SEQ: AtomicU64 = AtomicU64::new(1);
static LATEST_SYNC_GEN: OnceLock<StdMutex<HashMap<String, u64>>> = OnceLock::new();
static SYNC_SEMAPHORE: OnceLock<tokio::sync::Semaphore> = OnceLock::new();

const RULE_LIST_KEYS: [&str; 6] = [
    "direct_host",
    "direct_ip",
    "proxy_host",
    "proxy_ip",
    "block_host",
    "block_ip",
];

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
    let raw_target = parts.next().unwrap_or("/").to_string();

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

    let (status, resp) = dispatch(&method, &raw_target, body, sup).await;
    write_json(&mut stream, status, &resp).await
}

async fn with_store_blocking<T, F>(sup: &SharedSup, f: F) -> Result<T, String>
where
    T: Send + 'static,
    F: FnOnce(pw_model::Store) -> Result<T, String> + Send + 'static,
{
    let _sg = sup.store_lock().lock().await;
    let store = sup.store.clone();
    tokio::task::spawn_blocking(move || f(store))
        .await
        .map_err(|e| e.to_string())?
}

pub async fn dispatch(method: &str, raw_target: &str, body: &[u8], sup: SharedSup) -> (u16, Value) {
    let (path, query) = match raw_target.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (raw_target, None),
    };
    match (method, path) {
        ("GET", "/api/v1/status") => (200, json!(sup.status_async().await)),
        ("POST", "/api/v1/service/start")
        | ("POST", "/api/v1/service/restart")
        | ("POST", "/api/v1/service/reload") => match sup.start_or_reload_async().await {
            Ok(st) => (200, json!({ "ok": true, "status": st })),
            Err(e) => (409, json!({ "ok": false, "error": e, "status": sup.status_fast() })),
        },
        ("POST", "/api/v1/service/stop") => match sup.stop_async().await {
            Ok(st) => (200, json!({ "ok": true, "status": st })),
            Err((e, st)) => (500, json!({ "ok": false, "error": e, "status": st })),
        },
        ("GET", "/api/v1/config") => {
            match with_store_blocking(&sup, |s| s.load_config_with_rev().map_err(|e| e.to_string())).await {
                Ok((c, rev)) => {
                    let mut val = json!(c);
                    if let Some(obj) = val.as_object_mut() {
                        obj.insert("_rev".into(), Value::String(rev));
                    }
                    (200, val)
                }
                Err(e) => (500, json!({ "ok": false, "error": e })),
            }
        }
        ("PUT", "/api/v1/config") => {
            let expected_rev = serde_json::from_slice::<Value>(body)
                .ok()
                .and_then(|v| v.get("_rev").and_then(Value::as_str).map(str::to_string));
            let cfg: GlobalConfig = match serde_json::from_slice(body) {
                Ok(c) => c,
                Err(e) => return (400, json!({ "ok": false, "error": e.to_string() })),
            };
            if let Err(e) = cfg.forwarding.validated_route_table() {
                return (400, json!({ "ok": false, "error": e }));
            }
            match with_store_blocking(&sup, move |s| {
                s.save_config_checked(&cfg, expected_rev.as_deref())
                    .map_err(|e| e.to_string())
            })
            .await
            {
                Ok(new_rev) => (200, json!({ "ok": true, "_rev": new_rev })),
                Err(e) if e.contains("conflict:") => (409, json!({ "ok": false, "error": e })),
                Err(e) => (500, json!({ "ok": false, "error": e })),
            }
        }
        ("GET", "/api/v1/nodes") => {
            match with_store_blocking(&sup, |s| s.load_nodes().map_err(|e| e.to_string())).await {
                Ok(n) => (200, json!(n)),
                Err(e) => (500, json!({ "ok": false, "error": e })),
            }
        }
        ("POST", "/api/v1/nodes") => {
            let mut node: Node = match serde_json::from_slice(body) {
                Ok(n) => n,
                Err(e) => return (400, json!({ "ok": false, "error": e.to_string() })),
            };
            let res = with_store_blocking(&sup, move |s| {
                let mut nodes = s.load_nodes().map_err(|e| {
                    format!("refusing to overwrite nodes.json after read/parse failure: {e}")
                })?;
                if node.id.trim().is_empty() {
                    node.id = allocate_unique_node_id(&nodes);
                } else {
                    nodes.retain(|n| n.id != node.id);
                }
                let id = node.id.clone();
                nodes.push(node);
                validate_nodes_graph(&nodes).map_err(|e| format!("invalid_graph:{e}"))?;
                s.save_nodes(&nodes).map_err(|e| e.to_string())?;
                Ok(id)
            })
            .await;
            match res {
                Ok(id) => (200, json!({ "ok": true, "id": id })),
                Err(e) if e.starts_with("invalid_graph:") => {
                    (400, json!({ "ok": false, "error": &e["invalid_graph:".len()..] }))
                }
                Err(e) => (500, json!({ "ok": false, "error": e })),
            }
        }
        ("POST", "/api/v1/nodes/import-uri") => {
            let v: Value = match serde_json::from_slice(body) {
                Ok(v) => v,
                Err(e) => return (400, json!({ "ok": false, "error": e.to_string() })),
            };
            let raw = v.get("links").and_then(Value::as_str).unwrap_or("").to_string();
            let group = v.get("group").and_then(Value::as_str).unwrap_or("").to_string();
            let res = with_store_blocking(&sup, move |s| {
                let cfg = s.load_config().map_err(|e| e.to_string())?;
                let mut nodes = s.load_nodes().map_err(|e| {
                    format!("refusing to overwrite nodes.json after read/parse failure: {e}")
                })?;
                let cores = detect_installed_cores(&cfg);
                let parsed = parse_subscription_payload_bounded(
                    &raw,
                    &group,
                    1,
                    &cfg.subscribe,
                    None,
                    &cores,
                )
                .map_err(|e| format!("limit:{e}"))?;
                let count = parsed.len();
                for p in parsed {
                    nodes.retain(|n| n.id != p.id);
                    nodes.push(p);
                }
                s.save_nodes(&nodes).map_err(|e| e.to_string())?;
                Ok(count)
            })
            .await;
            match res {
                Ok(count) => (200, json!({ "ok": true, "imported": count })),
                Err(e) if e.starts_with("limit:") => {
                    (400, json!({ "ok": false, "error": &e["limit:".len()..] }))
                }
                Err(e) => (500, json!({ "ok": false, "error": e })),
            }
        }
        ("GET", "/api/v1/shunt-rules") => {
            match with_store_blocking(&sup, |s| s.load_shunt_rules().map_err(|e| e.to_string())).await {
                Ok(r) => (200, json!(r)),
                Err(e) => (500, json!({ "ok": false, "error": e })),
            }
        }
        ("PUT", "/api/v1/shunt-rules") => {
            let rules: Vec<ShuntRule> = match serde_json::from_slice(body) {
                Ok(r) => r,
                Err(e) => return (400, json!({ "ok": false, "error": e.to_string() })),
            };
            match with_store_blocking(&sup, move |s| s.save_shunt_rules(&rules).map_err(|e| e.to_string())).await {
                Ok(()) => (200, json!({ "ok": true })),
                Err(e) => (500, json!({ "ok": false, "error": e })),
            }
        }
        ("GET", "/api/v1/acls") => {
            match with_store_blocking(&sup, |s| s.load_acls().map_err(|e| e.to_string())).await {
                Ok(a) => (200, json!(a)),
                Err(e) => (500, json!({ "ok": false, "error": e })),
            }
        }
        ("PUT", "/api/v1/acls") => {
            let acls: Vec<AclRule> = match serde_json::from_slice(body) {
                Ok(a) => a,
                Err(e) => return (400, json!({ "ok": false, "error": e.to_string() })),
            };
            match with_store_blocking(&sup, move |s| s.save_acls(&acls).map_err(|e| e.to_string())).await {
                Ok(()) => (200, json!({ "ok": true })),
                Err(e) => (500, json!({ "ok": false, "error": e })),
            }
        }
        ("GET", "/api/v1/socks") => {
            match with_store_blocking(&sup, |s| s.load_socks().map_err(|e| e.to_string())).await {
                Ok(v) => (200, json!(v)),
                Err(e) => (500, json!({ "ok": false, "error": e })),
            }
        }
        ("PUT", "/api/v1/socks") => {
            let socks: Vec<SocksService> = match serde_json::from_slice(body) {
                Ok(v) => v,
                Err(e) => return (400, json!({ "ok": false, "error": e.to_string() })),
            };
            match with_store_blocking(&sup, move |s| s.save_socks(&socks).map_err(|e| e.to_string())).await {
                Ok(()) => (200, json!({ "ok": true })),
                Err(e) => (500, json!({ "ok": false, "error": e })),
            }
        }
        ("GET", "/api/v1/subscriptions") => {
            match with_store_blocking(&sup, |s| s.load_subscriptions().map_err(|e| e.to_string())).await {
                Ok(v) => (200, json!(v)),
                Err(e) => (500, json!({ "ok": false, "error": e })),
            }
        }
        ("PUT", "/api/v1/subscriptions") => {
            let subs: Vec<Subscription> = match serde_json::from_slice(body) {
                Ok(v) => v,
                Err(e) => return (400, json!({ "ok": false, "error": e.to_string() })),
            };
            match with_store_blocking(&sup, move |s| s.save_subscriptions(&subs).map_err(|e| e.to_string())).await {
                Ok(()) => (200, json!({ "ok": true })),
                Err(e) => (500, json!({ "ok": false, "error": e })),
            }
        }
        ("POST", "/api/v1/subscriptions/sync") => sync_subscriptions(body, sup).await,
        ("POST", "/api/v1/rules/update") => {
            let v: Value = serde_json::from_slice(body).unwrap_or_default();
            let target = v
                .get("target")
                .and_then(Value::as_str)
                .unwrap_or("gfwlist")
                .to_string();
            let cfg = match with_store_blocking(&sup, |s| s.load_config().map_err(|e| e.to_string())).await {
                Ok(c) => c,
                Err(e) => return (500, json!({ "ok": false, "error": e })),
            };
            let proxy_opt = if cfg.apps.use_proxy_for_updates {
                sup.active_local_socks_proxy()
            } else {
                None
            };
            let res = tokio::task::spawn_blocking(move || {
                update_rule_with_opts(
                    &target,
                    &cfg.rules,
                    &cfg.apps.gh_proxy_url,
                    proxy_opt.as_deref(),
                    Some(cfg.apps.geoview_file.as_str()),
                )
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
            let ids: Option<Vec<String>> = v.get("ids").and_then(Value::as_array).map(|arr| {
                arr.iter()
                    .filter_map(|x| x.as_str().map(str::to_string))
                    .collect()
            });
            let nodes: Vec<Node> = {
                let _sg = sup.store_lock().lock().await;
                let all = match sup.store.load_nodes() {
                    Ok(n) => n,
                    Err(e) => return (500, json!({ "ok": false, "error": e.to_string() })),
                };
                match ids {
                    Some(list) => all
                        .into_iter()
                        .filter(|n| list.contains(&n.id) && !n.protocol.is_special())
                        .collect(),
                    None => all
                        .into_iter()
                        .filter(|n| !n.protocol.is_special())
                        .collect(),
                }
            };
            let results = tcp_ping_nodes(&nodes, 3000).await;
            (200, json!({ "ok": true, "results": results }))
        }
        ("POST", "/api/v1/test/url") => {
            let v: Value = serde_json::from_slice(body).unwrap_or_default();
            let node_id = v.get("id").and_then(Value::as_str).unwrap_or("").to_string();
            let snap = match with_store_blocking(&sup, |s| s.load_snapshot().map_err(|e| e.to_string())).await {
                Ok(s) => s,
                Err(e) => return (500, json!({ "ok": false, "error": e })),
            };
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
            let cfg = match with_store_blocking(&sup, |s| s.load_config().map_err(|e| e.to_string())).await {
                Ok(c) => c,
                Err(e) => return (500, json!({ "ok": false, "error": e })),
            };
            let rules_dir = std::path::PathBuf::from(&cfg.rules.rules_dir);
            let res = tokio::task::spawn_blocking(move || read_all_rule_lists_with_rev(&rules_dir)).await;
            match res {
                Ok(Ok((mut map, rev))) => {
                    map.insert("_rev".into(), Value::String(rev));
                    (200, Value::Object(map))
                }
                Ok(Err(e)) => (500, json!({ "ok": false, "error": e })),
                Err(e) => (500, json!({ "ok": false, "error": e.to_string() })),
            }
        }
        ("PUT", "/api/v1/rule-lists") => {
            let v: Value = match serde_json::from_slice(body) {
                Ok(v) => v,
                Err(e) => return (400, json!({ "ok": false, "error": e.to_string() })),
            };
            let expected_rev = v.get("_rev").and_then(Value::as_str).map(str::to_string);
            let cfg = match with_store_blocking(&sup, |s| s.load_config().map_err(|e| e.to_string())).await {
                Ok(c) => c,
                Err(e) => return (500, json!({ "ok": false, "error": e })),
            };
            let rules_dir = std::path::PathBuf::from(&cfg.rules.rules_dir);
            let _sg = sup.store_lock().lock().await;
            let write_res = tokio::task::spawn_blocking(move || -> Result<String, (u16, String)> {
                std::fs::create_dir_all(&rules_dir).map_err(|e| (500, e.to_string()))?;
                if let Some(ref exp) = expected_rev {
                    let (_, cur_rev) = read_all_rule_lists_with_rev(&rules_dir)
                        .map_err(|e| (500, format!("failed to verify current rule lists: {e}")))?;
                    if cur_rev != *exp {
                        return Err((
                            409,
                            "conflict: rule lists were modified by another page or process; please refresh and retry"
                                .into(),
                        ));
                    }
                }
                for key in RULE_LIST_KEYS {
                    if let Some(txt) = v.get(key).and_then(Value::as_str) {
                        let normalized = txt.replace("\r\n", "\n");
                        pw_model::store::write_atomic(&rules_dir.join(key), normalized.as_bytes())
                            .map_err(|e| (500, e.to_string()))?;
                    }
                }
                let (_, new_rev) = read_all_rule_lists_with_rev(&rules_dir)
                    .map_err(|e| (500, e))?;
                Ok(new_rev)
            })
            .await;
            match write_res {
                Ok(Ok(new_rev)) => (200, json!({ "ok": true, "_rev": new_rev })),
                Ok(Err((code, e))) => (code, json!({ "ok": false, "error": e })),
                Err(e) => (500, json!({ "ok": false, "error": e.to_string() })),
            }
        }
        ("GET", "/api/v1/lan-clients") => {
            let list = tokio::task::spawn_blocking(list_lan_clients)
                .await
                .unwrap_or_default();
            (200, json!(list))
        }
        ("GET", "/api/v1/components") => {
            let cfg = match with_store_blocking(&sup, |s| s.load_config().map_err(|e| e.to_string())).await {
                Ok(c) => c,
                Err(e) => return (500, json!({ "ok": false, "error": e })),
            };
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
            let cfg = match with_store_blocking(&sup, |s| s.load_config().map_err(|e| e.to_string())).await {
                Ok(c) => c,
                Err(e) => return (500, json!({ "ok": false, "error": e })),
            };
            let proxy_opt = if cfg.apps.use_proxy_for_updates {
                sup.active_local_socks_proxy()
            } else {
                None
            };
            match tokio::task::spawn_blocking(move || {
                check_component_update_with_proxy(&comp, &cfg.apps, proxy_opt.as_deref())
            })
            .await
            {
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
            let allow_unverified = v
                .get("allow_unverified")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let cfg = match with_store_blocking(&sup, |s| s.load_config().map_err(|e| e.to_string())).await {
                Ok(c) => c,
                Err(e) => return (500, json!({ "ok": false, "error": e })),
            };
            let proxy_opt = if cfg.apps.use_proxy_for_updates {
                sup.active_local_socks_proxy()
            } else {
                None
            };
            match tokio::task::spawn_blocking(move || {
                update_component_with_proxy(
                    &comp,
                    &cfg.apps,
                    proxy_opt.as_deref(),
                    allow_unverified,
                )
            })
            .await
            {
                Ok(Ok(res)) => (200, json!({ "ok": true, "data": res })),
                Ok(Err(e)) => (409, json!({ "ok": false, "error": e.to_string() })),
                Err(e) => (500, json!({ "ok": false, "error": e.to_string() })),
            }
        }
        ("GET", "/api/v1/backups") => {
            match with_store_blocking(&sup, |s| s.list_backups().map_err(|e| e.to_string())).await {
                Ok(list) => (200, json!(list)),
                Err(e) => (500, json!({ "ok": false, "error": e })),
            }
        }
        ("POST", "/api/v1/backups/restore") => {
            let v: Value = serde_json::from_slice(body).unwrap_or_default();
            let name = v.get("name").and_then(Value::as_str).unwrap_or("").to_string();
            if name.is_empty() {
                return (400, json!({ "ok": false, "error": "missing backup `name`" }));
            }
            match with_store_blocking(&sup, move |s| {
                s.restore_backup(&name).map_err(|e| e.to_string())
            })
            .await
            {
                Ok(snap) => (
                    200,
                    json!({
                        "ok": true,
                        "nodes": snap.nodes.len(),
                        "shunt_rules": snap.shunt_rules.len(),
                        "acls": snap.acls.len(),
                        "socks": snap.socks.len(),
                        "subscriptions": snap.subscriptions.len()
                    }),
                ),
                Err(e) => (400, json!({ "ok": false, "error": e })),
            }
        }
        ("POST", "/api/v1/import-uci") => {
            let v: Value = if body.iter().all(|b| b.is_ascii_whitespace()) {
                Value::Object(serde_json::Map::new())
            } else {
                match serde_json::from_slice(body) {
                    Ok(val @ Value::Object(_)) => val,
                    Ok(_) => {
                        return (
                            400,
                            json!({ "ok": false, "error": "request body must be a JSON object" }),
                        );
                    }
                    Err(e) => {
                        return (
                            400,
                            json!({ "ok": false, "error": format!("invalid JSON body: {e}") }),
                        );
                    }
                }
            };
            let uci_path = match v.get("path") {
                None | Some(Value::Null) => "/etc/config/passwall".to_string(),
                Some(Value::String(s)) => s.clone(),
                Some(_) => {
                    return (
                        400,
                        json!({ "ok": false, "error": "`path` must be a string" }),
                    );
                }
            };
            let raw_mode = match v.get("mode") {
                None | Some(Value::Null) => "merge",
                Some(Value::String(s)) => s.as_str(),
                Some(_) => {
                    return (
                        400,
                        json!({ "ok": false, "error": "`mode` must be a string ('merge' or 'replace')" }),
                    );
                }
            };
            let mode = match uci::ImportMode::parse(raw_mode) {
                Ok(m) => m,
                Err(e) => return (400, json!({ "ok": false, "error": e.to_string() })),
            };
            let dry_run = match v.get("dry_run") {
                None | Some(Value::Null) => false,
                Some(Value::Bool(b)) => *b,
                Some(_) => {
                    return (
                        400,
                        json!({ "ok": false, "error": "`dry_run` must be a boolean" }),
                    );
                }
            };

            let parsed = tokio::task::spawn_blocking(move || {
                std::fs::read_to_string(&uci_path)
                    .map_err(|e| e.to_string())
                    .and_then(|t| uci::import_uci_str_with_report(&t).map_err(|e| e.to_string()))
            })
            .await;
            match parsed {
                Ok(Ok((incoming, report))) => {
                    let _sg = sup.store_lock().lock().await;
                    let store = sup.store.clone();
                    let write_res = tokio::task::spawn_blocking(move || {
                        if dry_run {
                            let existing = store.load_snapshot().map_err(|e| e.to_string())?;
                            let preview_merge =
                                uci::preview_uci_import(&existing, &incoming, uci::ImportMode::Merge);
                            let preview_replace =
                                uci::preview_uci_import(&existing, &incoming, uci::ImportMode::Replace);
                            let active_preview = match mode {
                                uci::ImportMode::Merge => preview_merge.clone(),
                                uci::ImportMode::Replace => preview_replace.clone(),
                            };
                            return Ok::<_, String>((
                                None,
                                None,
                                active_preview,
                                preview_merge,
                                preview_replace,
                            ));
                        }
                        // Issue 05: Execute read -> backup -> merge/replace -> save under ONE cross-process store lock
                        let ((final_snap, active_preview, preview_merge, preview_replace), backup_path) = store
                            .update_snapshot(Some("pre_uci"), |existing| {
                                let pm = uci::preview_uci_import(&existing, &incoming, uci::ImportMode::Merge);
                                let pr = uci::preview_uci_import(&existing, &incoming, uci::ImportMode::Replace);
                                let act = match mode {
                                    uci::ImportMode::Merge => pm.clone(),
                                    uci::ImportMode::Replace => pr.clone(),
                                };
                                let next = match mode {
                                    uci::ImportMode::Merge => uci::merge_snapshots_validated(existing, incoming)?,
                                    uci::ImportMode::Replace => uci::sanitize_replace_snapshot(incoming),
                                };
                                Ok((next.clone(), (next, act, pm, pr)))
                            })
                            .map_err(|e| format!("import failed: {e}"))?;
                        Ok((
                            Some(final_snap),
                            backup_path,
                            active_preview,
                            preview_merge,
                            preview_replace,
                        ))
                    })
                    .await;
                    match write_res {
                        Ok(Ok((snap_opt, backup_path, preview, preview_merge, preview_replace))) => {
                            if let Some(snap) = snap_opt {
                                (
                                    200,
                                    json!({
                                        "ok": true,
                                        "dry_run": false,
                                        "mode": mode.as_str(),
                                        "backup": backup_path.map(|p| p.display().to_string()),
                                        "report": report,
                                        "preview": preview,
                                        "nodes": snap.nodes.len(),
                                        "shunt_rules": snap.shunt_rules.len(),
                                        "acls": snap.acls.len(),
                                        "socks": snap.socks.len(),
                                        "subscriptions": snap.subscriptions.len()
                                    }),
                                )
                            } else {
                                (
                                    200,
                                    json!({
                                        "ok": true,
                                        "dry_run": true,
                                        "mode": mode.as_str(),
                                        "report": report,
                                        "preview": preview,
                                        "preview_merge": preview_merge,
                                        "preview_replace": preview_replace
                                    }),
                                )
                            }
                        }
                        Ok(Err(e)) => (500, json!({ "ok": false, "error": e })),
                        Err(e) => (500, json!({ "ok": false, "error": e.to_string() })),
                    }
                }
                Ok(Err(e)) => (400, json!({ "ok": false, "error": e })),
                Err(e) => (500, json!({ "ok": false, "error": e.to_string() })),
            }
        }
        ("GET", "/api/v1/logs") => (200, json!({ "logs": sup.read_logs(300) })),
        ("DELETE", "/api/v1/logs") => {
            sup.clear_logs();
            (200, json!({ "ok": true }))
        }
        ("DELETE", p) if p.starts_with("/api/v1/nodes/") => {
            let raw_id = &p["/api/v1/nodes/".len()..];
            let force = query.is_some_and(|qs| qs.split('&').any(|kv| kv == "force=1" || kv == "force=true"));
            let id = percent_decode_segment(raw_id);
            match with_store_blocking(&sup, move |s| {
                let snap = s.load_snapshot().map_err(|e| {
                    format!("refusing to overwrite nodes.json after read/parse failure: {e}")
                })?;
                if !force {
                    let refs = find_node_references(&snap, &id);
                    if !refs.is_empty() {
                        return Err(format!(
                            "in_use:node '{}' is still referenced by: {}",
                            id,
                            refs.join(", ")
                        ));
                    }
                }
                let mut nodes = snap.nodes;
                let before = nodes.len();
                nodes.retain(|n| n.id != id);
                s.save_nodes(&nodes).map_err(|e| e.to_string())?;
                Ok(before - nodes.len())
            })
            .await
            {
                Ok(deleted) => (200, json!({ "ok": true, "deleted": deleted })),
                Err(e) if e.starts_with("in_use:") => (
                    409,
                    json!({ "ok": false, "error": &e["in_use:".len()..] }),
                ),
                Err(e) => (500, json!({ "ok": false, "error": e })),
            }
        }
        ("PUT", p) if p.starts_with("/api/v1/nodes/") => {
            let id = percent_decode_segment(&p["/api/v1/nodes/".len()..]);
            let mut node: Node = match serde_json::from_slice(body) {
                Ok(n) => n,
                Err(e) => return (400, json!({ "ok": false, "error": e.to_string() })),
            };
            node.id = id.clone();
            match with_store_blocking(&sup, move |s| {
                let mut nodes = s.load_nodes().map_err(|e| {
                    format!("refusing to overwrite nodes.json after read/parse failure: {e}")
                })?;
                if let Some(existing) = nodes.iter_mut().find(|n| n.id == id) {
                    *existing = node;
                } else {
                    nodes.push(node);
                }
                validate_nodes_graph(&nodes).map_err(|e| format!("invalid_graph:{e}"))?;
                s.save_nodes(&nodes).map_err(|e| e.to_string())
            })
            .await
            {
                Ok(()) => (200, json!({ "ok": true })),
                Err(e) if e.starts_with("invalid_graph:") => {
                    (400, json!({ "ok": false, "error": &e["invalid_graph:".len()..] }))
                }
                Err(e) => (500, json!({ "ok": false, "error": e })),
            }
        }
        _ => (404, json!({ "error": format!("not found: {method} {path}") })),
    }
}

struct SubFetchOutcome {
    sub: Subscription,
    sync_gen: u64,
    status: &'static str,
    parsed: Option<Vec<Node>>,
    error: Option<String>,
}

fn sub_fetch_config_unchanged(before: &Subscription, current: &Subscription) -> bool {
    before.url == current.url
        && before.allow_insecure == current.allow_insecure
        && before.filter_keyword_mode == current.filter_keyword_mode
        && before.filter_discard_list == current.filter_discard_list
        && before.filter_keep_list == current.filter_keep_list
        && before.ss_type == current.ss_type
        && before.trojan_type == current.trojan_type
        && before.vmess_type == current.vmess_type
        && before.vless_type == current.vless_type
        && before.hysteria2_type == current.hysteria2_type
        && before.other_type == current.other_type
}

fn percent_decode_segment(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(val) = u8::from_str_radix(hex, 16) {
                    out.push(val);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).unwrap_or_else(|_| raw.to_string())
}

async fn sync_subscriptions(body: &[u8], sup: SharedSup) -> (u16, Value) {
    let v: Value = serde_json::from_slice(body).unwrap_or_default();
    let target_id = v.get("id").and_then(Value::as_str).map(str::to_string);

    // 1. Under store_lock, read config & subscription definitions AND atomically assign monotonic
    //    `LATEST_SYNC_GEN` so generation order strictly matches store read order (no out-of-order race).
    let (cfg, targets_with_gen) = {
        let _sg = sup.store_lock().lock().await;
        let store = sup.store.clone();
        let read_res = tokio::task::spawn_blocking(move || {
            let cfg = store
                .load_config()
                .map_err(|e| format!("load config failed: {e}"))?;
            let subs = store
                .load_subscriptions()
                .map_err(|e| format!("load subscriptions failed: {e}"))?;
            Ok::<_, String>((cfg, subs))
        })
        .await;
        let (cfg, subs) = match read_res {
            Ok(Ok(pair)) => pair,
            Ok(Err(e)) => return (500, json!({ "ok": false, "error": e })),
            Err(e) => return (500, json!({ "ok": false, "error": e.to_string() })),
        };

        let targets: Vec<Subscription> = subs
            .into_iter()
            .filter(|s| target_id.as_deref().is_none_or(|tid| tid == s.id))
            .collect();

        if targets.is_empty() {
            return (
                404,
                json!({
                    "ok": false,
                    "synced_nodes": 0,
                    "error": "no matching subscription found",
                    "results": []
                }),
            );
        }

        let map = LATEST_SYNC_GEN.get_or_init(|| StdMutex::new(HashMap::new()));
        let mut guard = map.lock().unwrap_or_else(|e| e.into_inner());
        let with_gen: Vec<(Subscription, u64)> = targets
            .into_iter()
            .map(|sub| {
                let sync_gen = SYNC_TASK_SEQ.fetch_add(1, Ordering::Relaxed);
                guard.insert(sub.id.clone(), sync_gen);
                (sub, sync_gen)
            })
            .collect();
        (cfg, with_gen)
    };

    // Limit concurrent sync tasks to prevent memory spikes on small routers (issue 23)
    let sem = SYNC_SEMAPHORE.get_or_init(|| tokio::sync::Semaphore::new(2));
    let _sync_permit = match sem.acquire().await {
        Ok(p) => p,
        Err(_) => return (503, json!({ "ok": false, "error": "sync queue unavailable" })),
    };

    // 2. Fetch and parse subscriptions lock-free in spawn_blocking with byte & node caps,
    //    and early-cancel any task already superseded by a newer sync_gen.
    let orig_sub_cfg = cfg.subscribe.clone();
    let cores = detect_installed_cores(&cfg);
    let active_proxy = if cfg.apps.use_proxy_for_updates {
        sup.active_local_socks_proxy()
    } else {
        None
    };
    let outcomes = tokio::task::spawn_blocking(move || {
        let is_superseded = |sub_id: &str, sync_gen: u64| -> bool {
            let map = LATEST_SYNC_GEN.get_or_init(|| StdMutex::new(HashMap::new()));
            let guard = map.lock().unwrap_or_else(|e| e.into_inner());
            guard.get(sub_id).is_some_and(|&g| g != sync_gen)
        };
        let mut results = Vec::with_capacity(targets_with_gen.len());
        for (sub, sync_gen) in targets_with_gen {
            if is_superseded(&sub.id, sync_gen) {
                results.push(SubFetchOutcome {
                    sub,
                    sync_gen,
                    status: "stale",
                    parsed: Some(Vec::new()),
                    error: Some("superseded before fetch".into()),
                });
                continue;
            }
            if sub.url.trim().is_empty() {
                results.push(SubFetchOutcome {
                    sub,
                    sync_gen,
                    status: "download_failed",
                    parsed: None,
                    error: Some("subscription URL is empty".into()),
                });
                continue;
            }
            let sub_proxy = match sub.access_mode.as_deref() {
                Some("direct") => None,
                _ => active_proxy.as_deref(),
            };
            match curl_get_with_opts(
                &sub.url,
                &cfg.apps.gh_proxy_url,
                sub_proxy,
                Some(MAX_SUBSCRIPTION_BYTES),
            ) {
                Ok(raw) => {
                    if is_superseded(&sub.id, sync_gen) {
                        results.push(SubFetchOutcome {
                            sub,
                            sync_gen,
                            status: "stale",
                            parsed: Some(Vec::new()),
                            error: Some("superseded before parse".into()),
                        });
                        continue;
                    }
                    match parse_subscription_payload_bounded(
                        &raw,
                        &sub.remark,
                        2,
                        &cfg.subscribe,
                        Some(&sub),
                        &cores,
                    ) {
                        Err(e) => {
                            results.push(SubFetchOutcome {
                                sub,
                                sync_gen,
                                status: "limit_exceeded",
                                parsed: None,
                                error: Some(e.to_string()),
                            });
                        }
                        Ok(parsed) if parsed.is_empty() => {
                            results.push(SubFetchOutcome {
                                sub,
                                sync_gen,
                                status: "parse_failed",
                                parsed: None,
                                error: Some("no valid proxy nodes parsed from payload".into()),
                            });
                        }
                        Ok(parsed) => {
                            results.push(SubFetchOutcome {
                                sub,
                                sync_gen,
                                status: "ok",
                                parsed: Some(parsed),
                                error: None,
                            });
                        }
                    }
                }
                Err(e) => {
                    results.push(SubFetchOutcome {
                        sub,
                        sync_gen,
                        status: "download_failed",
                        parsed: None,
                        error: Some(e.to_string()),
                    });
                }
            }
        }
        results
    })
    .await;

    let outcomes = match outcomes {
        Ok(list) => list,
        Err(e) => return (500, json!({ "ok": false, "error": e.to_string() })),
    };

    // 3. Re-acquire store_lock, re-read latest `config.toml`, `subscriptions.json`, and `nodes.json`
    //    inside `spawn_blocking`, discard stale/deleted/superseded/filter-changed results, and merge cleanly.
    let has_any_updates = outcomes.iter().any(|o| o.parsed.is_some());
    let (
        synced_total,
        succeeded_count,
        unchanged_count,
        stale_count,
        failed_errors,
        stale_reasons,
        per_sub_json,
    ) = if has_any_updates {
        let _sg = sup.store_lock().lock().await;
        let store = sup.store.clone();
        let commit_res = tokio::task::spawn_blocking(move || {
            let latest_cfg = store
                .load_config()
                .map_err(|e| format!("load config failed: {e}"))?;
            let global_filter_changed = latest_cfg.subscribe != orig_sub_cfg;
            let latest_subs = store
                .load_subscriptions()
                .map_err(|e| format!("load subscriptions failed: {e}"))?;
            let mut latest_nodes = store.load_nodes().map_err(|e| {
                format!("refusing to overwrite nodes.json after read/parse failure: {e}")
            })?;

            let latest_gen_snapshot: HashMap<String, u64> = {
                let map = LATEST_SYNC_GEN.get_or_init(|| StdMutex::new(HashMap::new()));
                map.lock().unwrap_or_else(|e| e.into_inner()).clone()
            };

            let mut synced_total = 0usize;
            let mut succeeded_count = 0usize;
            let mut unchanged_count = 0usize;
            let mut stale_count = 0usize;
            let mut failed_errors: Vec<String> = Vec::new();
            let mut stale_reasons: Vec<String> = Vec::new();
            let mut per_sub_json: Vec<Value> = Vec::with_capacity(outcomes.len());
            let mut any_changed = false;

            for o in outcomes {
                if let Some(parsed) = o.parsed {
                    if global_filter_changed {
                        let reason = "global subscribe filter settings changed during sync; discarded stale result";
                        stale_count += 1;
                        stale_reasons.push(format!("{}: {reason}", o.sub.remark));
                        per_sub_json.push(json!({
                            "id": o.sub.id,
                            "remark": o.sub.remark,
                            "status": "stale",
                            "count": 0,
                            "error": reason
                        }));
                        continue;
                    }

                    // Verify task generation is still the newest for this subscription
                    let is_latest_gen = latest_gen_snapshot
                        .get(&o.sub.id)
                        .is_none_or(|&g| g == o.sync_gen);
                    if !is_latest_gen {
                        let reason = "superseded by a newer sync request";
                        stale_count += 1;
                        stale_reasons.push(format!("{}: {reason}", o.sub.remark));
                        per_sub_json.push(json!({
                            "id": o.sub.id,
                            "remark": o.sub.remark,
                            "status": "stale",
                            "count": 0,
                            "error": reason
                        }));
                        continue;
                    }

                    // Verify subscription still exists and its URL/filter rules have not changed
                    let Some(current_sub) = latest_subs.iter().find(|s| s.id == o.sub.id) else {
                        let reason = "subscription was deleted during sync; discarded stale result";
                        stale_count += 1;
                        stale_reasons.push(format!("{}: {reason}", o.sub.remark));
                        per_sub_json.push(json!({
                            "id": o.sub.id,
                            "remark": o.sub.remark,
                            "status": "stale",
                            "count": 0,
                            "error": reason
                        }));
                        continue;
                    };
                    if !sub_fetch_config_unchanged(&o.sub, current_sub) {
                        let reason = "subscription URL or filter settings changed during sync; discarded stale result";
                        stale_count += 1;
                        stale_reasons.push(format!("{}: {reason}", current_sub.remark));
                        per_sub_json.push(json!({
                            "id": o.sub.id,
                            "remark": current_sub.remark,
                            "status": "stale",
                            "count": 0,
                            "error": reason
                        }));
                        continue;
                    }

                    let count = parsed.len();
                    let (merged, changed) =
                        merge_subscription_nodes_with_diff(latest_nodes, current_sub, parsed);
                    latest_nodes = merged;
                    if changed {
                        any_changed = true;
                        succeeded_count += 1;
                    } else {
                        unchanged_count += 1;
                    }
                    synced_total += count;
                    per_sub_json.push(json!({
                        "id": current_sub.id,
                        "remark": current_sub.remark,
                        "status": if changed { "ok" } else { "unchanged" },
                        "count": count,
                        "error": Value::Null
                    }));
                } else {
                    let err_msg = o.error.unwrap_or_else(|| "sync failed".into());
                    failed_errors.push(format!("{}: {}", o.sub.remark, err_msg));
                    per_sub_json.push(json!({
                        "id": o.sub.id,
                        "remark": o.sub.remark,
                        "status": o.status,
                        "count": 0,
                        "error": err_msg
                    }));
                }
            }

            if any_changed {
                store
                    .save_nodes(&latest_nodes)
                    .map_err(|e| e.to_string())?;
            }
            Ok::<_, String>((
                synced_total,
                succeeded_count,
                unchanged_count,
                stale_count,
                failed_errors,
                stale_reasons,
                per_sub_json,
            ))
        })
        .await;

        match commit_res {
            Ok(Ok(tuple)) => tuple,
            Ok(Err(e)) => return (500, json!({ "ok": false, "error": e })),
            Err(e) => return (500, json!({ "ok": false, "error": e.to_string() })),
        }
    } else {
        let mut failed_errors = Vec::new();
        let mut per_sub_json = Vec::with_capacity(outcomes.len());
        for o in outcomes {
            let err_msg = o.error.unwrap_or_else(|| "sync failed".into());
            failed_errors.push(format!("{}: {}", o.sub.remark, err_msg));
            per_sub_json.push(json!({
                "id": o.sub.id,
                "remark": o.sub.remark,
                "status": o.status,
                "count": 0,
                "error": err_msg
            }));
        }
        (0usize, 0usize, 0usize, 0usize, failed_errors, Vec::new(), per_sub_json)
    };

    let all_stale = failed_errors.is_empty()
        && stale_count > 0
        && succeeded_count == 0
        && unchanged_count == 0;
    let ok = failed_errors.is_empty() && !all_stale;
    let http_code = if ok {
        200
    } else if all_stale {
        409
    } else if synced_total > 0 {
        207
    } else {
        502
    };
    let error_summary = if !failed_errors.is_empty() {
        Value::String(failed_errors.join(" | "))
    } else if all_stale {
        Value::String(stale_reasons.join(" | "))
    } else {
        Value::Null
    };
    (
        http_code,
        json!({
            "ok": ok,
            "synced_nodes": synced_total,
            "succeeded_count": succeeded_count,
            "unchanged_count": unchanged_count,
            "stale_count": stale_count,
            "failed_count": failed_errors.len(),
            "failed": failed_errors.len(),
            "error": error_summary,
            "results": per_sub_json
        }),
    )
}

/// Allocate a collision-free ID for manually created nodes even after earlier nodes were deleted.
pub fn allocate_unique_node_id(existing: &[Node]) -> String {
    let used: HashSet<&str> = existing.iter().map(|n| n.id.as_str()).collect();
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    loop {
        let seq = MANUAL_ID_SEQ.fetch_add(1, Ordering::Relaxed);
        let candidate = format!("n_m_{ts:x}_{seq}");
        if !used.contains(candidate.as_str()) {
            return candidate;
        }
    }
}

fn detect_installed_cores(cfg: &GlobalConfig) -> InstalledCores {
    InstalledCores {
        has_tachyon: Path::new(&cfg.apps.tachyon_file).exists(),
        has_singbox: Path::new(&cfg.apps.sing_box_file).exists(),
        has_xray: Path::new(&cfg.apps.xray_file).exists(),
    }
}

/// Read a manual rule list file strictly: only `NotFound` is treated as empty;
/// I/O errors or invalid UTF-8 propagate as `Err` so a failed read can never wipe the file on save.
fn read_rule_list_text_strict(rules_dir: &Path, name: &str) -> Result<String, String> {
    let primary = rules_dir.join(name);
    match std::fs::read_to_string(&primary) {
        Ok(text) => return Ok(text),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("failed to read {}: {e}", primary.display())),
    }
    for fallback in [
        Path::new("/etc/passwall/rules"),
        Path::new("/usr/share/passwall/rules"),
    ] {
        let p = fallback.join(name);
        match std::fs::read_to_string(&p) {
            Ok(text) => return Ok(text),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(format!("failed to read {}: {e}", p.display())),
        }
    }
    Ok(String::new())
}

fn read_all_rule_lists_with_rev(
    rules_dir: &Path,
) -> Result<(serde_json::Map<String, Value>, String), String> {
    let mut map = serde_json::Map::new();
    let mut rev_material = Vec::new();
    for key in RULE_LIST_KEYS {
        let text = read_rule_list_text_strict(rules_dir, key)?;
        rev_material.extend_from_slice(key.as_bytes());
        rev_material.push(0);
        rev_material.extend_from_slice(text.as_bytes());
        rev_material.push(0);
        map.insert(key.into(), Value::String(text));
    }
    Ok((map, content_revision_hex(&rev_material)))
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
                _ => {
                    json!({ "id": id, "name": name, "ok": false, "status_code": 0, "rtt_ms": 0, "handshake_ms": 0 })
                }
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
                let host = if cols[3] == "*" {
                    String::new()
                } else {
                    cols[3].to_string()
                };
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
        207 => "Multi-Status",
        400 => "Bad Request",
        404 => "Not Found",
        409 => "Conflict",
        413 => "Payload Too Large",
        502 => "Bad Gateway",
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

#[derive(Debug, Clone)]
pub struct UnixHttpResponse {
    pub status_code: u16,
    pub body: String,
}

impl UnixHttpResponse {
    /// True when HTTP status is 2xx and the JSON body does not explicitly carry `"ok": false`.
    pub fn is_business_ok(&self) -> bool {
        if !(200..300).contains(&self.status_code) {
            return false;
        }
        if let Ok(v) = serde_json::from_str::<Value>(&self.body) {
            if v.get("ok").and_then(Value::as_bool) == Some(false) {
                return false;
            }
        }
        true
    }
}

/// Client helper: send an HTTP/1.1 JSON request over the daemon Unix socket and return both
/// the HTTP status code and response body.
pub async fn unix_request_full(
    socket_path: &Path,
    method: &str,
    path: &str,
    body: Option<&str>,
) -> Result<UnixHttpResponse, String> {
    let mut stream = UnixStream::connect(socket_path)
        .await
        .map_err(|e| format!("connect {} failed: {e}", socket_path.display()))?;
    let payload = body.unwrap_or("");
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
        payload.len()
    );
    stream
        .write_all(req.as_bytes())
        .await
        .map_err(|e| e.to_string())?;
    let mut resp = Vec::new();
    stream
        .read_to_end(&mut resp)
        .await
        .map_err(|e| e.to_string())?;
    if let Some(pos) = find_subslice(&resp, b"\r\n\r\n") {
        let head = String::from_utf8_lossy(&resp[..pos]);
        let status_code = head
            .lines()
            .next()
            .and_then(|line| line.split_whitespace().nth(1))
            .and_then(|code| code.parse::<u16>().ok())
            .unwrap_or(500);
        let body = String::from_utf8_lossy(&resp[pos + 4..]).into_owned();
        Ok(UnixHttpResponse { status_code, body })
    } else {
        Ok(UnixHttpResponse {
            status_code: 500,
            body: String::from_utf8_lossy(&resp).into_owned(),
        })
    }
}
