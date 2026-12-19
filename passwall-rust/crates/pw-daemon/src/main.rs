mod http_api;
mod supervisor;

use crate::http_api::{serve_unix, unix_request_full};
use crate::supervisor::Supervisor;
use pw_core::{CoreRunRequest, adapter_for};
use pw_model::{CoreType, Store, uci};
use pw_net::conflict::detect_conflicts_for_table;
use pw_sub::component::{check_component_update, list_components, update_component_with_proxy};
use pw_sub::rules::update_rule_with_opts;
use pw_sub::tester::{tcp_ping_nodes, url_test_node};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

const DEFAULT_CONFIG_DIR: &str = "/etc/passwall-rust";
const DEFAULT_SOCKET: &str = "/var/run/passwall-rs.sock";

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 {
        print_usage();
        std::process::exit(1);
    }

    let mut config_dir = PathBuf::from(DEFAULT_CONFIG_DIR);
    let mut socket_path = PathBuf::from(DEFAULT_SOCKET);
    let mut cmd_args: Vec<String> = Vec::new();
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--config-dir" | "-d" if i + 1 < args.len() => {
                config_dir = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            "--socket" | "-s" if i + 1 < args.len() => {
                socket_path = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            _ => {
                cmd_args.push(args[i].clone());
                i += 1;
            }
        }
    }

    let Some(cmd) = cmd_args.first().map(String::as_str) else {
        print_usage();
        std::process::exit(1);
    };

    match cmd {
        "version" => println!("passwall-rs {}", env!("CARGO_PKG_VERSION")),
        "daemon" => run_daemon(config_dir, socket_path).await,
        "status" => call_daemon_or_exit(&socket_path, "GET", "/api/v1/status", None).await,
        "start" => call_daemon_or_exit(&socket_path, "POST", "/api/v1/service/start", None).await,
        "stop" => call_daemon_or_exit(&socket_path, "POST", "/api/v1/service/stop", None).await,
        "restart" | "reload" => {
            call_daemon_or_exit(&socket_path, "POST", "/api/v1/service/reload", None).await
        }
        "api" => {
            let method = cmd_args.get(1).map(String::as_str).unwrap_or("GET");
            let path = cmd_args.get(2).map(String::as_str).unwrap_or("/api/v1/status");
            let body = cmd_args.get(3).map(String::as_str);
            call_daemon_or_exit(&socket_path, method, path, body).await;
        }
        "check-conflicts" => {
            let route_table = Store::new(&config_dir)
                .load_config()
                .ok()
                .and_then(|c| c.forwarding.validated_route_table().ok())
                .unwrap_or(101);
            let report = detect_conflicts_for_table(route_table);
            println!("{}", serde_json::to_string_pretty(&report).unwrap());
            if report.has_conflict {
                std::process::exit(2);
            }
        }
        "import-uci" => {
            let mut mode = uci::ImportMode::Merge;
            let mut dry_run = false;
            let mut positional: Vec<&str> = Vec::new();
            for a in cmd_args.iter().skip(1) {
                match a.as_str() {
                    "--merge" => mode = uci::ImportMode::Merge,
                    "--replace" => mode = uci::ImportMode::Replace,
                    "--dry-run" => dry_run = true,
                    other if other.starts_with("--") => {
                        eprintln!("Unknown import-uci option: {other} (supported: --merge, --replace, --dry-run)");
                        std::process::exit(1);
                    }
                    other => positional.push(other),
                }
            }
            let uci_path = positional
                .first()
                .copied()
                .unwrap_or("/etc/config/passwall");
            let out_dir = positional
                .get(1)
                .map(PathBuf::from)
                .unwrap_or(config_dir);
            let text = std::fs::read_to_string(uci_path).unwrap_or_else(|e| {
                eprintln!("Failed to read {uci_path}: {e}");
                std::process::exit(1);
            });
            let (incoming, report) = uci::import_uci_str_with_report(&text).unwrap_or_else(|e| {
                eprintln!("Failed to parse UCI: {e}");
                std::process::exit(1);
            });
            let store = Store::new(&out_dir);
            if dry_run {
                let existing = store.load_snapshot().unwrap_or_else(|e| {
                    eprintln!("Failed to load existing configuration: {e}");
                    std::process::exit(1);
                });
                let preview = uci::preview_uci_import(&existing, &incoming, mode);
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "dry_run": true,
                        "mode": mode.as_str(),
                        "report": report,
                        "preview": preview,
                    }))
                    .unwrap()
                );
                return;
            }
            let (final_snap, backup) = store
                .update_snapshot(Some("pre_uci"), |existing| {
                    let next = match mode {
                        uci::ImportMode::Merge => uci::merge_snapshots_validated(existing, incoming)?,
                        uci::ImportMode::Replace => uci::sanitize_replace_snapshot(incoming),
                    };
                    Ok((next.clone(), next))
                })
                .unwrap_or_else(|e| {
                    eprintln!("Failed to import UCI snapshot: {e}");
                    std::process::exit(1);
                });
            if let Some(bak) = backup {
                println!("Backed up previous configuration to {}", bak.display());
            }
            println!(
                "Imported ({}) {} nodes, {} shunt rules, {} ACLs, {} socks, {} subscriptions into {}",
                mode.as_str(),
                final_snap.nodes.len(),
                final_snap.shunt_rules.len(),
                final_snap.acls.len(),
                final_snap.socks.len(),
                final_snap.subscriptions.len(),
                out_dir.display()
            );
        }
        "list-backups" => {
            let store = Store::new(config_dir);
            match store.list_backups() {
                Ok(list) => println!("{}", serde_json::to_string_pretty(&list).unwrap()),
                Err(e) => {
                    eprintln!("Error: {e}");
                    std::process::exit(1);
                }
            }
        }
        "restore-backup" => {
            let Some(name) = cmd_args.get(1) else {
                eprintln!("Usage: passwall-rs restore-backup <backup_name>");
                std::process::exit(1);
            };
            let store = Store::new(config_dir);
            match store.restore_backup(name) {
                Ok(snap) => println!(
                    "Restored backup '{name}': {} nodes, {} shunt rules, {} ACLs, {} socks, {} subscriptions",
                    snap.nodes.len(),
                    snap.shunt_rules.len(),
                    snap.acls.len(),
                    snap.socks.len(),
                    snap.subscriptions.len()
                ),
                Err(e) => {
                    eprintln!("Failed to restore backup '{name}': {e}");
                    std::process::exit(1);
                }
            }
        }
        "gen-config" => {
            let dir = cmd_args.get(1).map(PathBuf::from).unwrap_or(config_dir);
            let node_id = cmd_args.get(2).cloned();
            let core_str = cmd_args.get(3).map(String::as_str).unwrap_or("tachyon");
            let snap = Store::new(dir).load_snapshot().expect("load store");
            let core = CoreType::parse_loose(core_str).unwrap_or(CoreType::Tachyon);
            let adapter = adapter_for(core);
            let req = CoreRunRequest {
                flag: "cli".into(),
                node_id: node_id.or(snap.config.node.clone()),
                redir_port: Some(snap.config.forwarding.redir_port),
                tcp_proxy_way: snap.config.forwarding.tcp_proxy_way,
                local_socks_address: Some("127.0.0.1".into()),
                local_socks_port: Some(snap.config.node_socks_port),
                ..Default::default()
            };
            let out = adapter.generate_config(&req, &snap).expect("generate config");
            println!("{}", out.config_text);
        }
        "components" => {
            let cfg = Store::new(config_dir).load_config().unwrap_or_default();
            println!("{}", serde_json::to_string_pretty(&list_components(&cfg.apps)).unwrap());
        }
        "check-component" => {
            let comp = cmd_args.get(1).map(String::as_str).unwrap_or("tachyon");
            let cfg = Store::new(config_dir).load_config().unwrap_or_default();
            match check_component_update(comp, &cfg.apps) {
                Ok(res) => println!("{}", serde_json::to_string_pretty(&res).unwrap()),
                Err(e) => {
                    eprintln!("Error: {e}");
                    std::process::exit(1);
                }
            }
        }
        "update-component" => {
            let allow_unverified = cmd_args.iter().any(|a| a == "--allow-unverified");
            let comp = cmd_args
                .iter()
                .skip(1)
                .find(|a| !a.starts_with("--"))
                .map(String::as_str)
                .unwrap_or("tachyon");
            let cfg = Store::new(config_dir).load_config().unwrap_or_default();
            match update_component_with_proxy(comp, &cfg.apps, None, allow_unverified) {
                Ok(res) => println!("{}", serde_json::to_string_pretty(&res).unwrap()),
                Err(e) => {
                    eprintln!("Error: {e}");
                    std::process::exit(1);
                }
            }
        }
        "update-rule" => {
            let target = cmd_args.get(1).map(String::as_str).unwrap_or("gfwlist");
            let cfg = Store::new(config_dir).load_config().unwrap_or_default();
            match update_rule_with_opts(
                target,
                &cfg.rules,
                &cfg.apps.gh_proxy_url,
                None,
                Some(cfg.apps.geoview_file.as_str()),
            ) {
                Ok(p) => println!("Updated {target} -> {p}"),
                Err(e) => {
                    eprintln!("Error: {e}");
                    std::process::exit(1);
                }
            }
        }
        "ping" => {
            let snap = Store::new(config_dir).load_snapshot().unwrap_or_default();
            let nodes: Vec<_> = snap.nodes.into_iter().filter(|n| !n.protocol.is_special()).collect();
            let res = tcp_ping_nodes(&nodes, 3000).await;
            println!("{}", serde_json::to_string_pretty(&res).unwrap());
        }
        "url-test" => {
            let node_id = cmd_args.get(1).map(String::as_str).unwrap_or("");
            let snap = Store::new(config_dir).load_snapshot().unwrap_or_default();
            let res = url_test_node(&snap, node_id, &snap.config.runtime.url_test_url).await;
            println!("{}", serde_json::to_string_pretty(&res).unwrap());
        }
        other => {
            eprintln!("Unknown command: {other}");
            print_usage();
            std::process::exit(1);
        }
    }
}

async fn run_daemon(config_dir: PathBuf, socket_path: PathBuf) {
    let store = Store::new(config_dir);
    let _ = store.ensure_dir();
    // Issue 01: Complete interrupted transaction recovery BEFORE reading enabled flags or serving APIs
    if let Err(e) = store.recover_interrupted_tx() {
        eprintln!("Warning: interrupted transaction recovery failed: {e}");
    }
    let sup = Arc::new(Supervisor::new(store));

    // Start Unix socket server before auto-start so status/management calls are never blocked at boot
    let srv_sup = sup.clone();
    let sock_clone = socket_path.clone();
    let server = tokio::spawn(async move {
        if let Err(e) = serve_unix(&sock_clone, srv_sup).await {
            eprintln!("Unix socket server error: {e}");
        }
    });

    // Auto-start pipeline if enabled (with persisted last_good fallback on draft failure),
    // and pre-warm component version cache in background
    {
        let boot_sup = sup.clone();
        tokio::spawn(async move {
            let store_warm = boot_sup.store.clone();
            let _ = tokio::task::spawn_blocking(move || {
                if let Ok(cfg) = store_warm.load_config() {
                    let _ = list_components(&cfg.apps);
                }
            })
            .await;
            match boot_sup.auto_start_async().await {
                Ok(Some(_)) => {}
                Ok(None) => {}
                Err(e) => {
                    boot_sup.append_log(&format!("Auto-start skipped: {e}"));
                }
            }
        });
    }

    // Spawn lightweight watchdog (checks children & 15s trial window every 2s under owned lifecycle_lock).
    // Uses a Notify wake-up instead of abort() so in-flight blocking work finishes cleanly before shutdown.
    let wd_sup = sup.clone();
    let wd_stop = Arc::new(tokio::sync::Notify::new());
    let wd_stop_rx = wd_stop.clone();
    let wd_task = tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(2));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                _ = wd_stop_rx.notified() => break,
                _ = interval.tick() => {}
            }
            if wd_sup.is_shutting_down() {
                break;
            }
            wd_sup.watchdog_tick_async().await;
        }
    });

    // Wait for SIGINT or SIGTERM for coordinated shutdown under lifecycle_lock (issue 12)
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigterm = signal(SignalKind::terminate()).expect("SIGTERM handler");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {},
            _ = sigterm.recv() => {},
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }

    sup.begin_shutdown();
    wd_stop.notify_waiters();
    server.abort();
    let _ = wd_task.await;
    if let Err(e) = sup.shutdown_async().await {
        eprintln!("Warning during shutdown cleanup: {e}");
    }
    let _ = std::fs::remove_file(&socket_path);
}

async fn call_daemon_or_exit(socket: &PathBuf, method: &str, path: &str, body: Option<&str>) {
    match unix_request_full(socket, method, path, body).await {
        Ok(resp) => {
            println!("{}", resp.body);
            if !resp.is_business_ok() {
                // Exit code 2 distinguishes business rejection / rollback from daemon transport error (1)
                std::process::exit(2);
            }
        }
        Err(e) => {
            eprintln!("{{\"error\":\"{e}\"}}");
            std::process::exit(1);
        }
    }
}

fn print_usage() {
    eprintln!(
        "passwall-rs {}\nUsage: passwall-rs [--config-dir DIR] [--socket SOCK] <command>\nCommands:\n  daemon | start | stop | restart | reload | status\n  api <METHOD> <PATH> [JSON_BODY]\n  import-uci [--merge|--replace] [--dry-run] [uci_path] [out_dir]\n  list-backups | restore-backup <backup_name>\n  gen-config [config_dir] [node_id] [core]\n  check-conflicts | components | check-component <name> | update-component <name>\n  update-rule <target> | ping | url-test <node_id> | version",
        env!("CARGO_PKG_VERSION")
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http_api::dispatch;
    use crate::supervisor::{ServiceState, compute_backoff_secs};
    use pw_model::{GlobalConfig, Node, Protocol, Subscription};
    use serde_json::json;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::Instant;

    static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(1);

    fn temp_store(label: &str) -> (PathBuf, Store, Arc<Supervisor>) {
        let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "pw_daemon_test_{label}_{}_{seq}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let store = Store::new(&dir);
        store.ensure_dir().unwrap();
        let mut cfg = GlobalConfig::with_defaults();
        cfg.logging.log_file = dir.join("daemon.log").display().to_string();
        cfg.runtime.run_dir = dir.join("run").display().to_string();
        cfg.runtime.cache_dir = dir.join("cache").display().to_string();
        // Give each parallel test its own non-overlapping local DNS ports
        let port_offset = (seq as u16) * 4;
        cfg.forwarding.dnsmasq_port = 21400 + port_offset;
        cfg.forwarding.chinadns_port = 25300 + port_offset;
        cfg.forwarding.dns_listen_port = 26300 + port_offset;
        store.save_config(&cfg).unwrap();
        let sup = Arc::new(Supervisor::new(store.clone()));
        sup.enable_test_mode();
        (dir, store, sup)
    }

    #[tokio::test(flavor = "current_thread")]
    async fn corrupted_nodes_file_blocks_all_write_endpoints_without_overwriting() {
        let (dir, _store, sup) = temp_store("corrupt_nodes");
        let nodes_path = dir.join("nodes.json");
        let corrupted_bytes = b"{not valid json!!!";
        std::fs::write(&nodes_path, corrupted_bytes).unwrap();

        let new_node = serde_json::to_vec(&Node {
            remarks: "Manual".into(),
            address: "1.2.3.4".into(),
            ..Default::default()
        })
        .unwrap();

        let (code1, body1) = dispatch("POST", "/api/v1/nodes", &new_node, sup.clone()).await;
        assert_eq!(code1, 500);
        assert_eq!(body1["ok"], json!(false));

        let (code2, _) = dispatch(
            "POST",
            "/api/v1/nodes/import-uri",
            br#"{"links":"vless://11111111-1111-1111-1111-111111111111@1.2.3.4:443#A","group":"g"}"#,
            sup.clone(),
        )
        .await;
        assert_eq!(code2, 500);

        let (code3, _) = dispatch("PUT", "/api/v1/nodes/n_1", &new_node, sup.clone()).await;
        assert_eq!(code3, 500);

        let (code4, _) = dispatch("DELETE", "/api/v1/nodes/n_1", b"", sup.clone()).await;
        assert_eq!(code4, 500);

        // Original corrupted file content must remain byte-for-byte untouched
        assert_eq!(std::fs::read(&nodes_path).unwrap(), corrupted_bytes);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn manual_node_id_allocation_never_collides_after_delete() {
        let (dir, store, sup) = temp_store("manual_id");
        let n1 = Node {
            id: "n_1".into(),
            remarks: "first".into(),
            address: "1.1.1.1".into(),
            ..Default::default()
        };
        let n2 = Node {
            id: "n_2".into(),
            remarks: "second".into(),
            address: "2.2.2.2".into(),
            ..Default::default()
        };
        store.save_nodes(&[n1, n2]).unwrap();

        // Delete n_1 so nodes.len() == 1 and n_2 still exists
        let (del_code, _) = dispatch("DELETE", "/api/v1/nodes/n_1", b"", sup.clone()).await;
        assert_eq!(del_code, 200);

        // Create a new node with empty id; must NOT overwrite n_2
        let payload = serde_json::to_vec(&Node {
            id: String::new(),
            remarks: "third".into(),
            address: "3.3.3.3".into(),
            ..Default::default()
        })
        .unwrap();
        let (post_code, resp) = dispatch("POST", "/api/v1/nodes", &payload, sup.clone()).await;
        assert_eq!(post_code, 200);
        let created_id = resp["id"].as_str().unwrap().to_string();
        assert_ne!(created_id, "n_2");

        let all = store.load_nodes().unwrap();
        assert_eq!(all.len(), 2);
        assert!(all.iter().any(|n| n.id == "n_2" && n.remarks == "second"));
        assert!(all.iter().any(|n| n.id == created_id && n.remarks == "third"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn subscription_sync_preserves_concurrent_edits_and_reports_failures() {
        use tokio::io::AsyncWriteExt;
        use tokio::net::TcpListener;

        let (dir, store, sup) = temp_store("sub_sync_concurrent");
        // Ensure at least one core exists so URI parser selects a core
        let mut cfg = store.load_config().unwrap();
        cfg.apps.tachyon_file = "/bin/sh".into();
        store.save_config(&cfg).unwrap();

        // Local slow HTTP server simulating subscription fetch latency
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                tokio::time::sleep(Duration::from_millis(250)).await;
                let body = "vless://11111111-1111-1111-1111-111111111111@4.4.4.4:443?security=tls&sni=sub.test#SubNode\n";
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.shutdown().await;
            }
        });

        store
            .save_subscriptions(&[
                Subscription {
                    id: "sub_good".into(),
                    remark: "GoodSub".into(),
                    url: format!("http://{addr}/sub"),
                    ..Default::default()
                },
                Subscription {
                    id: "sub_bad".into(),
                    remark: "BadSub".into(),
                    url: "http://127.0.0.1:1/unreachable".into(),
                    ..Default::default()
                },
            ])
            .unwrap();

        // Kick off sync and concurrently add a manual node while HTTP fetch is in flight
        let sup_sync = sup.clone();
        let sync_task = tokio::spawn(async move {
            dispatch("POST", "/api/v1/subscriptions/sync", b"{}", sup_sync).await
        });

        tokio::time::sleep(Duration::from_millis(60)).await;
        let manual_payload = serde_json::to_vec(&Node {
            id: "manual_concurrent".into(),
            remarks: "AddedDuringSync".into(),
            address: "9.9.9.9".into(),
            protocol: Protocol::Vless,
            ..Default::default()
        })
        .unwrap();
        let (m_code, _) = dispatch("POST", "/api/v1/nodes", &manual_payload, sup.clone()).await;
        assert_eq!(m_code, 200);

        let (sync_code, sync_body) = sync_task.await.unwrap();
        let _ = srv.await;

        // One succeeded, one failed -> partial failure (207, ok=false, synced_nodes=1, per-sub results)
        assert_eq!(sync_code, 207);
        assert_eq!(sync_body["ok"], json!(false));
        assert_eq!(sync_body["synced_nodes"], json!(1));
        assert_eq!(sync_body["failed"], json!(1));
        assert_eq!(sync_body["results"].as_array().unwrap().len(), 2);

        // Both the concurrent manual edit AND the synced subscription node MUST exist
        let nodes = store.load_nodes().unwrap();
        assert!(nodes.iter().any(|n| n.id == "manual_concurrent"));
        assert!(nodes.iter().any(|n| n.sub_id.as_deref() == Some("sub_good") && n.address == "4.4.4.4"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn reload_preflight_failure_keeps_existing_service_running() {
        let (dir, store, sup) = temp_store("reload_preflight");

        // Inject a running dummy critical process
        sup.inject_running_proc_for_test(
            "core:Tachyon",
            PathBuf::from("/bin/sleep"),
            vec!["30".into()],
            true,
            0,
            Instant::now(),
        );
        let before = sup.status_async().await;
        assert!(before.running);
        assert_eq!(before.state, ServiceState::Running);
        let orig_pid = before.processes[0].pid;

        // Point config to a missing node -> reload preflight MUST fail without killing orig_pid
        let mut cfg = store.load_config().unwrap();
        cfg.node = Some("nonexistent_node_id".into());
        store.save_config(&cfg).unwrap();

        let (code, body) = dispatch("POST", "/api/v1/service/reload", b"", sup.clone()).await;
        assert_eq!(code, 409);
        assert_eq!(body["ok"], json!(false));

        let after = sup.status_async().await;
        assert!(after.running);
        assert_eq!(after.state, ServiceState::Running);
        assert_eq!(after.processes.len(), 1);
        assert_eq!(after.processes[0].pid, orig_pid);
        assert!(after.last_error.is_some());

        let _ = sup.stop_async().await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn watchdog_backoff_stable_reset_and_exhaustion_fail_open() {
        let (dir, _store, sup) = temp_store("watchdog");
        assert_eq!(compute_backoff_secs(0), 1);
        assert_eq!(compute_backoff_secs(1), 2);
        assert_eq!(compute_backoff_secs(2), 4);
        assert_eq!(compute_backoff_secs(5), 30);

        // 1. Stable-run counter reset test
        let t0 = Instant::now();
        sup.inject_running_proc_for_test(
            "core:Tachyon",
            PathBuf::from("/bin/sleep"),
            vec!["30".into()],
            true,
            4,
            t0,
        );
        sup.watchdog_tick_at(t0 + Duration::from_secs(65));
        let st_reset = sup.status_fast();
        assert_eq!(st_reset.state, ServiceState::Running);
        assert_eq!(st_reset.processes[0].restarts, 0);
        let _ = sup.stop_async().await;

        // 2. Exhaustion fail-open test: critical proc already at restart limit 10 exits immediately
        let t1 = Instant::now();
        sup.inject_running_proc_for_test(
            "core:Tachyon",
            PathBuf::from("/bin/sh"),
            vec!["-c".into(), "exit 1".into()],
            true,
            10,
            t1,
        );
        sup.inject_running_proc_for_test(
            "dnsmasq",
            PathBuf::from("/bin/sleep"),
            vec!["30".into()],
            true,
            0,
            t1,
        );
        // Wait briefly for `sh -c exit 1` to exit
        tokio::time::sleep(Duration::from_millis(80)).await;
        sup.watchdog_tick_at(t1 + Duration::from_secs(1));

        let st_failed = sup.status_fast();
        assert!(!st_failed.running);
        assert_eq!(st_failed.state, ServiceState::Failed);
        assert!(st_failed.processes.is_empty());
        assert!(st_failed.last_error.is_some());

        // Subsequent ticks must NOT spam the log file
        let log_after_fail = sup.read_logs(500);
        sup.watchdog_tick_at(t1 + Duration::from_secs(5));
        sup.watchdog_tick_at(t1 + Duration::from_secs(10));
        assert_eq!(sup.read_logs(500), log_after_fail);

        // 3. Watchdog backoff & recovery test: exits once, respawns after backoff, returns to Running
        let marker = dir.join("respawn_once.marker");
        let script = dir.join("flaky_core.sh");
        std::fs::write(
            &script,
            format!(
                "#!/bin/sh\nif [ ! -f \"{m}\" ]; then\n  touch \"{m}\"\n  exit 1\nfi\nexec /bin/sleep 30\n",
                m = marker.display()
            ),
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let t2 = Instant::now();
        sup.inject_running_proc_for_test("core:Flaky", script, vec![], true, 0, t2);
        tokio::time::sleep(Duration::from_millis(80)).await;
        // First tick detects exit -> Recovering, schedules 1s backoff
        sup.watchdog_tick_at(t2 + Duration::from_millis(100));
        assert_eq!(sup.status_fast().state, ServiceState::Recovering);
        // Before backoff expires -> still Recovering
        sup.watchdog_tick_at(t2 + Duration::from_millis(500));
        assert_eq!(sup.status_fast().state, ServiceState::Recovering);
        // After backoff expires -> respawns and returns to Running
        sup.watchdog_tick_at(t2 + Duration::from_secs(2));
        let st_rec = sup.status_fast();
        assert_eq!(st_rec.state, ServiceState::Running);
        assert!(st_rec.running);
        assert_eq!(st_rec.processes[0].restarts, 1);

        let _ = sup.stop_async().await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn reload_activation_failure_rolls_back_to_previous_valid_runtime() {
        let (dir, store, sup) = temp_store("reload_rollback");

        let good_bin = dir.join("good_core.sh");
        let bad_run_bin = dir.join("bad_run_core.sh");
        std::fs::write(
            &good_bin,
            "#!/bin/sh\nif [ \"$1\" = \"check\" ]; then exit 0; fi\nexec /bin/sleep 30\n",
        )
        .unwrap();
        // Passes `check`, crashes immediately on `run` to exercise Phase B health check & rollback
        std::fs::write(
            &bad_run_bin,
            "#!/bin/sh\nif [ \"$1\" = \"check\" ]; then exit 0; fi\nexit 1\n",
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let p755 = std::fs::Permissions::from_mode(0o755);
            std::fs::set_permissions(&good_bin, p755.clone()).unwrap();
            std::fs::set_permissions(&bad_run_bin, p755).unwrap();
        }

        let node_good = Node {
            id: "n_good".into(),
            remarks: "GoodNode".into(),
            core_type: CoreType::Tachyon,
            protocol: Protocol::Vless,
            address: "1.1.1.1".into(),
            port: 443,
            uuid: Some("11111111-1111-1111-1111-111111111111".into()),
            ..Default::default()
        };
        let node_bad = Node {
            id: "n_bad".into(),
            remarks: "BadNode".into(),
            core_type: CoreType::Tachyon,
            protocol: Protocol::Vless,
            address: "2.2.2.2".into(),
            port: 443,
            uuid: Some("22222222-2222-2222-2222-222222222222".into()),
            ..Default::default()
        };
        store.save_nodes(&[node_good, node_bad]).unwrap();

        let mut cfg = store.load_config().unwrap();
        cfg.enabled = true;
        cfg.node = Some("n_good".into());
        cfg.apps.tachyon_file = good_bin.display().to_string();
        cfg.apps.chinadns_ng_file = good_bin.display().to_string();
        store.save_config(&cfg).unwrap();

        // 1. Cold start enters Trial, and promotes to Running + persists last_good once trial window elapses
        let (c1, _) = dispatch("POST", "/api/v1/service/start", b"", sup.clone()).await;
        assert_eq!(c1, 200);
        assert_eq!(sup.status_fast().state, ServiceState::Trial);
        assert!(store.load_last_good_snapshot().unwrap().is_none(), "last_good must not be committed before trial passes");
        sup.watchdog_tick_at(Instant::now() + Duration::from_secs(20));
        let st1 = sup.status_fast();
        assert_eq!(st1.state, ServiceState::Running);
        assert_eq!(st1.active_node.as_deref(), Some("n_good"));
        assert!(!st1.using_fallback);
        assert_eq!(
            store.load_last_good_snapshot().unwrap().unwrap().config.node.as_deref(),
            Some("n_good")
        );

        // 2. Switch to n_bad with crashing binary -> Phase A passes, Phase B fails & rolls back to n_good
        cfg.node = Some("n_bad".into());
        cfg.apps.tachyon_file = bad_run_bin.display().to_string();
        store.save_config(&cfg).unwrap();

        let (c2, b2) = dispatch("POST", "/api/v1/service/reload", b"", sup.clone()).await;
        assert_eq!(c2, 409);
        assert_eq!(b2["ok"], json!(false));
        assert!(
            b2["error"]
                .as_str()
                .unwrap_or("")
                .contains("rolled back"),
            "expected rollback message, got: {b2}"
        );

        let st2 = sup.status_fast();
        assert_eq!(st2.state, ServiceState::Running);
        assert!(st2.running);
        assert_eq!(st2.active_node.as_deref(), Some("n_good"));
        assert_eq!(st2.configured_node.as_deref(), Some("n_bad"));
        assert!(st2.using_fallback);

        // 3. Review 01: Stop & recreate a fresh Supervisor (simulating daemon reboot) while disk still holds n_bad.
        //    auto_start_async() MUST recover n_good from persisted `.snapshots/last_good`!
        let _ = sup.stop_async().await;
        let sup_rebooted = Arc::new(Supervisor::new(store.clone()));
        sup_rebooted.enable_test_mode();
        let booted = sup_rebooted.auto_start_async().await.expect("reboot auto-start should fall back to last_good");
        let st3 = booted.expect("should have started");
        assert_eq!(st3.state, ServiceState::Running);
        assert!(st3.running);
        assert!(st3.using_fallback);
        assert_eq!(st3.active_node.as_deref(), Some("n_good"));
        assert_eq!(st3.configured_node.as_deref(), Some("n_bad"));
        assert!(st3.last_error.is_some());

        // Review 11: After stop, ZERO `gen_*` directories remain in run_dir
        let _ = sup_rebooted.stop_async().await;
        let run_dir = PathBuf::from(&cfg.runtime.run_dir);
        let remaining_gens: Vec<_> = std::fs::read_dir(&run_dir)
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_str().is_some_and(|n| n.starts_with("gen_")))
            .collect();
        assert!(
            remaining_gens.is_empty(),
            "stale gen_* dirs left after stop: {remaining_gens:?}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn stop_when_never_started_emits_zero_teardown() {
        let (dir, _store, sup) = temp_store("stop_noop");
        let _ = sup.stop_async().await;
        let _ = sup.stop_async().await;
        assert_eq!(sup.teardown_invocation_count(), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn empty_uci_and_whitespace_nodes_protect_existing_data() {
        let (dir, store, sup) = temp_store("empty_uci_ws");
        let orig_node = Node {
            id: "n_keep".into(),
            remarks: "KeepMe".into(),
            address: "1.2.3.4".into(),
            ..Default::default()
        };
        store.save_nodes(&[orig_node]).unwrap();
        let mut cfg = store.load_config().unwrap();
        cfg.enabled = true;
        cfg.node = Some("n_keep".into());
        store.save_config(&cfg).unwrap();

        // Review 04: Empty UCI import via API must be rejected (400) and preserve existing data
        let empty_uci = dir.join("empty_uci");
        std::fs::write(&empty_uci, "").unwrap();
        let body = json!({ "path": empty_uci.display().to_string() }).to_string();
        let (code, resp) = dispatch("POST", "/api/v1/import-uci", body.as_bytes(), sup.clone()).await;
        assert_eq!(code, 400);
        assert_eq!(resp["ok"], json!(false));
        assert_eq!(store.load_nodes().unwrap().len(), 1);
        assert!(store.load_config().unwrap().enabled);

        // Review 09: Whitespace-only nodes.json must reject writes and preserve raw bytes
        let ws_bytes = b"   \n\t  ";
        std::fs::write(dir.join("nodes.json"), ws_bytes).unwrap();
        let new_node = serde_json::to_vec(&Node {
            remarks: "ShouldFail".into(),
            address: "9.9.9.9".into(),
            ..Default::default()
        })
        .unwrap();
        let (w_code, w_resp) = dispatch("POST", "/api/v1/nodes", &new_node, sup.clone()).await;
        assert_eq!(w_code, 500);
        assert_eq!(w_resp["ok"], json!(false));
        assert_eq!(std::fs::read(dir.join("nodes.json")).unwrap(), ws_bytes);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn subscription_sync_discards_stale_result_when_sub_deleted_during_fetch() {
        use tokio::io::AsyncWriteExt;
        use tokio::net::TcpListener;

        let (dir, store, sup) = temp_store("sub_deleted_in_flight");
        let mut cfg = store.load_config().unwrap();
        cfg.apps.tachyon_file = "/bin/sh".into();
        store.save_config(&cfg).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                tokio::time::sleep(Duration::from_millis(250)).await;
                let body = "vless://11111111-1111-1111-1111-111111111111@7.7.7.7:443?security=tls&sni=del.test#DeletedSubNode\n";
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.shutdown().await;
            }
        });

        store
            .save_subscriptions(&[Subscription {
                id: "sub_to_del".into(),
                remark: "TempSub".into(),
                url: format!("http://{addr}/sub"),
                ..Default::default()
            }])
            .unwrap();

        let sup_sync = sup.clone();
        let sync_task = tokio::spawn(async move {
            dispatch("POST", "/api/v1/subscriptions/sync", b"{}", sup_sync).await
        });

        // Delete the subscription while HTTP fetch is still in flight
        tokio::time::sleep(Duration::from_millis(60)).await;
        let (put_code, _) = dispatch("PUT", "/api/v1/subscriptions", b"[]", sup.clone()).await;
        assert_eq!(put_code, 200);

        let (_sync_code, sync_body) = sync_task.await.unwrap();
        let _ = srv.await;

        // Result must be marked stale and ZERO orphan nodes written to nodes.json
        assert_eq!(sync_body["results"][0]["status"], json!("stale"));
        assert!(
            store.load_nodes().unwrap().is_empty(),
            "stale sync wrote nodes for deleted subscription!"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn missing_chinadns_rejected_and_unix_socket_reports_non_ok_status() {
        let (dir, store, sup) = temp_store("chinadns_and_unix_rc");
        let good_bin = dir.join("fake_core.sh");
        std::fs::write(&good_bin, "#!/bin/sh\nexit 0\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&good_bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        store
            .save_nodes(&[Node {
                id: "n1".into(),
                address: "1.1.1.1".into(),
                uuid: Some("11111111-1111-1111-1111-111111111111".into()),
                ..Default::default()
            }])
            .unwrap();
        let mut cfg = store.load_config().unwrap();
        cfg.node = Some("n1".into());
        cfg.apps.tachyon_file = good_bin.display().to_string();
        cfg.apps.chinadns_ng_file = dir.join("missing_chinadns").display().to_string();
        store.save_config(&cfg).unwrap();

        // Serve real Unix socket and verify Review 07 (missing chinadns-ng error) + Review 15 (HTTP 409 -> !is_business_ok)
        let sock_path = dir.join("test.sock");
        let srv_sup = sup.clone();
        let sp = sock_path.clone();
        let srv = tokio::spawn(async move {
            let _ = serve_unix(&sp, srv_sup).await;
        });
        tokio::time::sleep(Duration::from_millis(50)).await;

        let resp = unix_request_full(&sock_path, "POST", "/api/v1/service/reload", None)
            .await
            .unwrap();
        assert_eq!(resp.status_code, 409);
        assert!(!resp.is_business_ok());
        assert!(resp.body.contains("chinadns-ng"));

        srv.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn trial_window_catches_delayed_exit_and_port_not_ready_without_polluting_last_good() {
        let (dir, store, sup) = temp_store("trial_delayed_exit");

        let good_bin = dir.join("good_core.sh");
        let delayed_crash_bin = dir.join("delayed_crash_core.sh");
        std::fs::write(
            &good_bin,
            "#!/bin/sh\nif [ \"$1\" = \"check\" ]; then exit 0; fi\nexec /bin/sleep 30\n",
        )
        .unwrap();
        // Passes `check`, survives 120ms immediate health check, then crashes after 350ms!
        std::fs::write(
            &delayed_crash_bin,
            "#!/bin/sh\nif [ \"$1\" = \"check\" ]; then exit 0; fi\nsleep 0.35\nexit 1\n",
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let p755 = std::fs::Permissions::from_mode(0o755);
            std::fs::set_permissions(&good_bin, p755.clone()).unwrap();
            std::fs::set_permissions(&delayed_crash_bin, p755).unwrap();
        }

        let n_good = Node {
            id: "n_good".into(),
            remarks: "GoodNode".into(),
            core_type: CoreType::Tachyon,
            protocol: Protocol::Vless,
            address: "1.1.1.1".into(),
            port: 443,
            uuid: Some("11111111-1111-1111-1111-111111111111".into()),
            ..Default::default()
        };
        let n_delayed = Node {
            id: "n_delayed".into(),
            remarks: "DelayedCrashNode".into(),
            core_type: CoreType::Tachyon,
            protocol: Protocol::Vless,
            address: "2.2.2.2".into(),
            port: 443,
            uuid: Some("22222222-2222-2222-2222-222222222222".into()),
            ..Default::default()
        };
        store.save_nodes(&[n_good, n_delayed]).unwrap();

        let mut cfg = store.load_config().unwrap();
        cfg.enabled = true;
        cfg.node = Some("n_good".into());
        cfg.apps.tachyon_file = good_bin.display().to_string();
        cfg.apps.chinadns_ng_file = good_bin.display().to_string();
        store.save_config(&cfg).unwrap();

        // Start n_good and promote it after trial window
        let (c1, _) = dispatch("POST", "/api/v1/service/start", b"", sup.clone()).await;
        assert_eq!(c1, 200);
        sup.watchdog_tick_at(Instant::now() + Duration::from_secs(20));
        assert_eq!(sup.status_fast().state, ServiceState::Running);
        assert_eq!(
            store.load_last_good_snapshot().unwrap().unwrap().config.node.as_deref(),
            Some("n_good")
        );

        // Switch to delayed-crashing n_delayed -> enters Trial, does NOT overwrite last_good!
        cfg.node = Some("n_delayed".into());
        cfg.apps.tachyon_file = delayed_crash_bin.display().to_string();
        store.save_config(&cfg).unwrap();

        let (c2, _) = dispatch("POST", "/api/v1/service/reload", b"", sup.clone()).await;
        assert_eq!(c2, 200);
        assert_eq!(sup.status_fast().state, ServiceState::Trial);
        assert_eq!(
            store.load_last_good_snapshot().unwrap().unwrap().config.node.as_deref(),
            Some("n_good"),
            "last_good MUST remain n_good while n_delayed is in trial!"
        );

        // Wait for n_delayed to crash, then trigger watchdog -> must automatically roll back to n_good!
        tokio::time::sleep(Duration::from_millis(500)).await;
        sup.watchdog_tick_async().await;
        let st_after = sup.status_fast();
        assert_eq!(st_after.state, ServiceState::Running);
        assert_eq!(st_after.active_node.as_deref(), Some("n_good"));
        assert!(st_after.using_fallback);
        assert_eq!(
            store.load_last_good_snapshot().unwrap().unwrap().config.node.as_deref(),
            Some("n_good")
        );

        // Process alive but required local TCP port not listening -> rejected & rolled back!
        cfg.node = Some("n_delayed".into());
        cfg.apps.tachyon_file = good_bin.display().to_string();
        cfg.node_socks_port = 59991;
        store.save_config(&cfg).unwrap();
        sup.set_force_port_probe_for_test(true);
        sup.set_trial_window_for_test(Duration::from_secs(15));
        // Disable port probe only for rollback? No, rollback uses previous_good which has port 1070.
        // Instead test cold start with port probe enabled on unused port -> must fail with port timeout.
        let _ = sup.stop_async().await;
        let (c3, b3) = dispatch("POST", "/api/v1/service/start", b"", sup.clone()).await;
        assert_eq!(c3, 409);
        assert!(
            b3["error"].as_str().unwrap_or("").contains("did not become ready"),
            "expected port readiness error, got: {b3}"
        );

        let _ = sup.stop_async().await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn failed_network_teardown_reports_error_retains_marker_and_recovers_on_retry() {
        let (dir, _store, sup) = temp_store("teardown_fail_retry");
        let applied = pw_net::nft::AppliedNetwork {
            route_table: 101,
            nft_table_created: true,
            v4_rule_added: true,
            v4_route_added: true,
            v6_rule_added: false,
            v6_route_added: false,
        };
        sup.inject_applied_net_for_test(applied);
        sup.set_fail_teardown_for_test(true);

        // First stop fails network cleanup -> HTTP 500, ok=false, network_cleanup_pending=true, marker preserved!
        let (c1, b1) = dispatch("POST", "/api/v1/service/stop", b"", sup.clone()).await;
        assert_eq!(c1, 500);
        assert_eq!(b1["ok"], json!(false));
        assert_eq!(b1["status"]["network_cleanup_pending"], json!(true));
        assert!(dir.join("run/applied_net.json").exists());

        // Second stop after clearing failure -> succeeds (HTTP 200, ok=true), marker removed!
        sup.set_fail_teardown_for_test(false);
        let (c2, b2) = dispatch("POST", "/api/v1/service/stop", b"", sup.clone()).await;
        assert_eq!(c2, 200);
        assert_eq!(b2["ok"], json!(true));
        assert_eq!(b2["status"]["network_cleanup_pending"], json!(false));
        assert!(!dir.join("run/applied_net.json").exists());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn bare_uci_section_rejected_and_dry_run_merge_replace_backup_restore_work() {
        let (dir, store, sup) = temp_store("uci_safe_import");
        store
            .save_nodes(&[Node {
                id: "existing_1".into(),
                remarks: "KeepMe".into(),
                address: "1.1.1.1".into(),
                ..Default::default()
            }])
            .unwrap();

        // Issue 03: Bare `config global` with zero options MUST be rejected without wiping nodes
        let bare = dir.join("bare_uci");
        std::fs::write(&bare, "config global\n").unwrap();
        let body_bare = json!({ "path": bare.display().to_string(), "mode": "replace" }).to_string();
        let (c_bare, _) = dispatch("POST", "/api/v1/import-uci", body_bare.as_bytes(), sup.clone()).await;
        assert_eq!(c_bare, 400);
        assert_eq!(store.load_nodes().unwrap().len(), 1);

        // Unknown mode must return 400
        let valid_uci = dir.join("valid_uci");
        std::fs::write(
            &valid_uci,
            "config nodes 'n_new'\n\toption type 'Tachyon'\n\toption protocol 'vless'\n\toption address '5.5.5.5'\n\toption port '443'\n\toption uuid '11111111-1111-1111-1111-111111111111'\n",
        )
        .unwrap();
        let body_bad_mode = json!({ "path": valid_uci.display().to_string(), "mode": "overwrite_all" }).to_string();
        let (c_bad, _) = dispatch("POST", "/api/v1/import-uci", body_bad_mode.as_bytes(), sup.clone()).await;
        assert_eq!(c_bad, 400);

        // Dry run returns merge & replace previews without modifying store
        let body_dry = json!({ "path": valid_uci.display().to_string(), "dry_run": true }).to_string();
        let (c_dry, b_dry) = dispatch("POST", "/api/v1/import-uci", body_dry.as_bytes(), sup.clone()).await;
        assert_eq!(c_dry, 200);
        assert_eq!(b_dry["preview_merge"]["nodes"]["added"], json!(1));
        assert_eq!(b_dry["preview_merge"]["nodes"]["removed"], json!(0));
        assert_eq!(b_dry["preview_replace"]["nodes"]["removed"], json!(1));
        assert_eq!(store.load_nodes().unwrap().len(), 1);

        // Explicit replace overwrites and creates backup, then restore brings existing_1 back
        let body_rep = json!({ "path": valid_uci.display().to_string(), "mode": "replace" }).to_string();
        let (c_rep, b_rep) = dispatch("POST", "/api/v1/import-uci", body_rep.as_bytes(), sup.clone()).await;
        assert_eq!(c_rep, 200);
        assert_eq!(b_rep["nodes"], json!(1));
        assert_eq!(store.load_nodes().unwrap()[0].id, "n_new");

        let (c_list, b_list) = dispatch("GET", "/api/v1/backups", b"", sup.clone()).await;
        assert_eq!(c_list, 200);
        let bak_name = b_list.as_array().unwrap()[0].as_str().unwrap().to_string();
        let body_res = json!({ "name": bak_name }).to_string();
        let (c_res, _) = dispatch("POST", "/api/v1/backups/restore", body_res.as_bytes(), sup.clone()).await;
        assert_eq!(c_res, 200);
        assert_eq!(store.load_nodes().unwrap()[0].id, "existing_1");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn all_stale_subscription_sync_returns_409_and_detects_global_filter_change() {
        use tokio::io::AsyncWriteExt;
        use tokio::net::TcpListener;

        let (dir, store, sup) = temp_store("sub_global_filter_stale");
        let mut cfg = store.load_config().unwrap();
        cfg.apps.tachyon_file = "/bin/sh".into();
        store.save_config(&cfg).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                tokio::time::sleep(Duration::from_millis(220)).await;
                let body = "vless://11111111-1111-1111-1111-111111111111@8.8.8.8:443?security=tls&sni=f.test#FilterTest\n";
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.shutdown().await;
            }
        });

        store
            .save_subscriptions(&[Subscription {
                id: "sub_f".into(),
                remark: "FilterSub".into(),
                url: format!("http://{addr}/sub"),
                ..Default::default()
            }])
            .unwrap();

        let sup_sync = sup.clone();
        let sync_task = tokio::spawn(async move {
            dispatch("POST", "/api/v1/subscriptions/sync", b"{}", sup_sync).await
        });

        // Mutate global subscribe filter settings mid-flight!
        tokio::time::sleep(Duration::from_millis(60)).await;
        cfg.subscribe.filter_keyword_mode = 1;
        cfg.subscribe.filter_discard_list = vec!["FilterTest".into()];
        let cfg_bytes = serde_json::to_vec(&cfg).unwrap();
        let (put_c, _) = dispatch("PUT", "/api/v1/config", &cfg_bytes, sup.clone()).await;
        assert_eq!(put_c, 200);

        let (sync_code, sync_body) = sync_task.await.unwrap();
        let _ = srv.await;

        assert_eq!(sync_code, 409);
        assert_eq!(sync_body["ok"], json!(false));
        assert_eq!(sync_body["stale_count"], json!(1));
        assert_eq!(sync_body["synced_nodes"], json!(0));
        assert!(store.load_nodes().unwrap().is_empty());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn shutdown_blocks_new_reloads_and_leaves_no_orphan_processes() {
        let (dir, store, sup) = temp_store("coordinated_shutdown");
        sup.inject_running_proc_for_test(
            "core:Tachyon",
            PathBuf::from("/bin/sleep"),
            vec!["30".into()],
            true,
            0,
            Instant::now(),
        );
        let mut cfg = store.load_config().unwrap();
        cfg.node = Some("n1".into());
        store.save_config(&cfg).unwrap();

        sup.shutdown_async().await.unwrap();
        assert!(sup.is_shutting_down());
        assert!(!sup.status_fast().running);
        assert!(sup.status_fast().processes.is_empty());

        // Reload attempts after shutdown signal MUST be rejected immediately
        let (c, b) = dispatch("POST", "/api/v1/service/reload", b"", sup.clone()).await;
        assert_eq!(c, 409);
        assert!(b["error"].as_str().unwrap_or("").contains("shutting down"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn config_optimistic_rev_rule_list_read_error_and_cyclic_node_api_protection() {
        let (dir, store, sup) = temp_store("r4_api_protections");
        let rules_dir = dir.join("rules");
        std::fs::create_dir_all(&rules_dir).unwrap();
        let mut cfg = store.load_config().unwrap();
        cfg.rules.rules_dir = rules_dir.display().to_string();
        store.save_config(&cfg).unwrap();

        // Issue 05: Stale config `_rev` MUST return 409 without overwriting concurrent update
        let (gc1, mut body_a) = dispatch("GET", "/api/v1/config", b"", sup.clone()).await;
        assert_eq!(gc1, 200);
        let (gc2, mut body_b) = dispatch("GET", "/api/v1/config", b"", sup.clone()).await;
        assert_eq!(gc2, 200);
        assert!(body_a["_rev"].as_str().is_some());

        body_a["apps"]["gh_proxy_url"] = json!("https://gh-proxy.org");
        let bytes_a = serde_json::to_vec(&body_a).unwrap();
        let (pc_a, resp_a) = dispatch("PUT", "/api/v1/config", &bytes_a, sup.clone()).await;
        assert_eq!(pc_a, 200);
        assert_ne!(resp_a["_rev"], body_a["_rev"]);

        body_b["enabled"] = json!(true);
        let bytes_b = serde_json::to_vec(&body_b).unwrap();
        let (pc_b, _) = dispatch("PUT", "/api/v1/config", &bytes_b, sup.clone()).await;
        assert_eq!(pc_b, 409);
        assert_eq!(store.load_config().unwrap().apps.gh_proxy_url, "https://gh-proxy.org");

        // Issue 06: Invalid UTF-8 in `proxy_host` MUST make GET /api/v1/rule-lists fail (500), never return empty ""
        let bad_bytes = b"good.com\n\xff\xfe\xfd\n";
        std::fs::write(rules_dir.join("proxy_host"), bad_bytes).unwrap();
        let (rl_code, rl_body) = dispatch("GET", "/api/v1/rule-lists", b"", sup.clone()).await;
        assert_eq!(rl_code, 500);
        assert_eq!(rl_body["ok"], json!(false));

        // Issue 03: Saving a self-cyclic URLTest node via POST /api/v1/nodes MUST return 400
        let cyclic = serde_json::to_vec(&Node {
            id: "u_cycle".into(),
            protocol: Protocol::UrlTest,
            urltest: Some(pw_model::UrlTestConfig {
                nodes: vec!["u_cycle".into()],
                ..Default::default()
            }),
            ..Default::default()
        })
        .unwrap();
        let (nc, nb) = dispatch("POST", "/api/v1/nodes", &cyclic, sup.clone()).await;
        assert_eq!(nc, 400);
        assert!(nb["error"].as_str().unwrap_or("").contains("cycle"));

        // Issue 07: Deleting an active referenced node MUST return 409 unless `?force=1` is passed
        store
            .save_nodes(&[Node {
                id: "active_n1".into(),
                remarks: "Active".into(),
                address: "1.1.1.1".into(),
                ..Default::default()
            }])
            .unwrap();
        let mut cfg_ref = store.load_config().unwrap();
        cfg_ref.node = Some("active_n1".into());
        store.save_config(&cfg_ref).unwrap();

        let (dc1, db1) = dispatch("DELETE", "/api/v1/nodes/active_n1", b"", sup.clone()).await;
        assert_eq!(dc1, 409);
        assert!(db1["error"].as_str().unwrap_or("").contains("config.node"));
        assert_eq!(store.load_nodes().unwrap().len(), 1);

        let (dc2, _) = dispatch("DELETE", "/api/v1/nodes/active_n1?force=1", b"", sup.clone()).await;
        assert_eq!(dc2, 200);
        assert!(store.load_nodes().unwrap().is_empty());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn manual_stop_cancels_pending_auto_start_and_hanging_check_aborts_on_shutdown() {
        let (dir, store, sup) = temp_store("r4_lifecycle_bounds");

        // 1. Issue 13: Manual Stop before delayed auto_start_async cancels boot auto-start
        let mut cfg = store.load_config().unwrap();
        cfg.enabled = true;
        cfg.node = Some("n1".into());
        store.save_config(&cfg).unwrap();
        let _ = sup.stop_async().await;
        let auto_res = sup.auto_start_async().await.unwrap();
        assert!(auto_res.is_none(), "auto_start must not override a manual Stop");

        // 2. Issue 12: A hanging core `check` subprocess MUST be interrupted by shutdown_async promptly
        let hang_bin = dir.join("hang_check.sh");
        std::fs::write(&hang_bin, "#!/bin/sh\nexec /bin/sleep 60\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&hang_bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        store
            .save_nodes(&[Node {
                id: "n_hang".into(),
                core_type: CoreType::Tachyon,
                protocol: Protocol::Vless,
                address: "1.1.1.1".into(),
                port: 443,
                uuid: Some("11111111-1111-1111-1111-111111111111".into()),
                ..Default::default()
            }])
            .unwrap();
        cfg.node = Some("n_hang".into());
        cfg.apps.tachyon_file = hang_bin.display().to_string();
        cfg.apps.chinadns_ng_file = hang_bin.display().to_string();
        store.save_config(&cfg).unwrap();

        let sup_reload = sup.clone();
        let reload_task = tokio::spawn(async move { sup_reload.start_or_reload_async().await });
        tokio::time::sleep(Duration::from_millis(120)).await;
        let t0 = Instant::now();
        sup.shutdown_async().await.unwrap();
        let elapsed = t0.elapsed();
        let reload_res = reload_task.await.unwrap();
        assert!(reload_res.is_err());
        assert!(
            elapsed < Duration::from_secs(3),
            "shutdown blocked on hanging core check for {elapsed:?}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
