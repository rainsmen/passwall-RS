mod http_api;
mod supervisor;

use crate::http_api::{serve_unix, unix_request};
use crate::supervisor::Supervisor;
use pw_core::{CoreRunRequest, adapter_for};
use pw_model::{CoreType, Store, uci};
use pw_net::conflict::detect_conflicts;
use pw_sub::component::{check_component_update, list_components, update_component};
use pw_sub::rules::update_rule;
use pw_sub::tester::{tcp_ping_nodes, url_test_node};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Mutex;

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
            let report = detect_conflicts();
            println!("{}", serde_json::to_string_pretty(&report).unwrap());
            if report.has_conflict {
                std::process::exit(2);
            }
        }
        "import-uci" => {
            let uci_path = cmd_args
                .get(1)
                .map(String::as_str)
                .unwrap_or("/etc/config/passwall");
            let out_dir = cmd_args
                .get(2)
                .map(PathBuf::from)
                .unwrap_or(config_dir);
            let text = std::fs::read_to_string(uci_path).unwrap_or_else(|e| {
                eprintln!("Failed to read {uci_path}: {e}");
                std::process::exit(1);
            });
            let snap = uci::import_uci_str(&text).unwrap_or_else(|e| {
                eprintln!("Failed to parse UCI: {e}");
                std::process::exit(1);
            });
            Store::new(&out_dir).save_snapshot(&snap).unwrap_or_else(|e| {
                eprintln!("Failed to save snapshot: {e}");
                std::process::exit(1);
            });
            println!(
                "Imported {} nodes, {} shunt rules, {} ACLs, {} socks, {} subscriptions into {}",
                snap.nodes.len(),
                snap.shunt_rules.len(),
                snap.acls.len(),
                snap.socks.len(),
                snap.subscriptions.len(),
                out_dir.display()
            );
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
            let comp = cmd_args.get(1).map(String::as_str).unwrap_or("tachyon");
            let cfg = Store::new(config_dir).load_config().unwrap_or_default();
            match update_component(comp, &cfg.apps) {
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
            match update_rule(target, &cfg.rules, &cfg.apps.gh_proxy_url) {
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
    let sup = Arc::new(Mutex::new(Supervisor::new(store)));

    // Auto-start pipeline if config.enabled == true, and pre-warm component version cache in background
    {
        let mut guard = sup.lock().await;
        if let Ok(cfg) = guard.store.load_config() {
            let apps_warm = cfg.apps.clone();
            tokio::task::spawn_blocking(move || {
                let _ = list_components(&apps_warm);
            });
            if cfg.enabled {
                if let Err(e) = guard.start() {
                    guard.append_log(&format!("Auto-start skipped: {e}"));
                }
            }
        }
    }

    // Spawn lightweight watchdog (checks children every 5s)
    let wd_sup = sup.clone();
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(5));
        loop {
            interval.tick().await;
            wd_sup.lock().await.watchdog_tick();
        }
    });

    let srv_sup = sup.clone();
    let sock_clone = socket_path.clone();
    let server = tokio::spawn(async move {
        if let Err(e) = serve_unix(&sock_clone, srv_sup).await {
            eprintln!("Unix socket server error: {e}");
        }
    });

    // Wait for SIGINT or SIGTERM for clean teardown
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

    server.abort();
    sup.lock().await.stop();
    let _ = std::fs::remove_file(&socket_path);
}

async fn call_daemon_or_exit(socket: &PathBuf, method: &str, path: &str, body: Option<&str>) {
    match unix_request(socket, method, path, body).await {
        Ok(resp) => println!("{resp}"),
        Err(e) => {
            eprintln!("{{\"error\":\"{e}\"}}");
            std::process::exit(1);
        }
    }
}

fn print_usage() {
    eprintln!(
        "passwall-rs {}\nUsage: passwall-rs [--config-dir DIR] [--socket SOCK] <command>\nCommands:\n  daemon | start | stop | restart | reload | status\n  api <METHOD> <PATH> [JSON_BODY]\n  import-uci [uci_path] [out_dir]\n  gen-config [config_dir] [node_id] [core]\n  check-conflicts | components | check-component <name> | update-component <name>\n  update-rule <target> | ping | url-test <node_id> | version",
        env!("CARGO_PKG_VERSION")
    );
}
