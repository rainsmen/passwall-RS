use pw_core::{CoreRunRequest, adapter_for};
use pw_model::{Node, StoreSnapshot};
use serde::{Deserialize, Serialize};
use std::net::TcpListener;
use std::time::{Duration, Instant};
use tokio::net::TcpStream;
use tokio::process::Command;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PingResult {
    pub node_id: String,
    pub ok: bool,
    pub rtt_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub handshake_ms: Option<u64>,
    pub status_code: Option<u16>,
    pub error: Option<String>,
}

/// Concurrent pure-Rust TCP ping across a slice of nodes.
pub async fn tcp_ping_nodes(nodes: &[Node], timeout_ms: u64) -> Vec<PingResult> {
    let mut handles = Vec::with_capacity(nodes.len());
    for node in nodes {
        let id = node.id.clone();
        let addr = node.address.clone();
        let port = node.port;
        handles.push(tokio::spawn(async move {
            let start = Instant::now();
            let target = if addr.contains(':') && !addr.starts_with('[') {
                format!("[{addr}]:{port}")
            } else {
                format!("{addr}:{port}")
            };
            match tokio::time::timeout(Duration::from_millis(timeout_ms), TcpStream::connect(&target)).await {
                Ok(Ok(_)) => PingResult {
                    node_id: id,
                    ok: true,
                    rtt_ms: Some(start.elapsed().as_millis() as u64),
                    handshake_ms: None,
                    status_code: None,
                    error: None,
                },
                Ok(Err(e)) => PingResult {
                    node_id: id,
                    ok: false,
                    rtt_ms: None,
                    handshake_ms: None,
                    status_code: None,
                    error: Some(e.to_string()),
                },
                Err(_) => PingResult {
                    node_id: id,
                    ok: false,
                    rtt_ms: None,
                    handshake_ms: None,
                    status_code: None,
                    error: Some("timeout".into()),
                },
            }
        }));
    }

    let mut out = Vec::with_capacity(handles.len());
    for h in handles {
        if let Ok(res) = h.await {
            out.push(res);
        }
    }
    out
}

/// Real URL latency test for a node: spawns a temporary local SOCKS instance via its CoreAdapter,
/// probes `probe_url` via `curl --socks5-hostname`, and tears down cleanly.
pub async fn url_test_node(snap: &StoreSnapshot, node_id: &str, probe_url: &str) -> PingResult {
    let Some(node) = snap.find_node(node_id) else {
        return PingResult {
            node_id: node_id.into(),
            ok: false,
            rtt_ms: None,
            handshake_ms: None,
            status_code: None,
            error: Some("node not found".into()),
        };
    };

    let Some(local_port) = pick_free_port() else {
        return PingResult {
            node_id: node_id.into(),
            ok: false,
            rtt_ms: None,
            handshake_ms: None,
            status_code: None,
            error: Some("no free local port".into()),
        };
    };

    let adapter = adapter_for(node.core_type);
    let bin = adapter.binary_path(&snap.config.apps);
    let cfg_path = std::env::temp_dir().join(format!("pw_urltest_{node_id}_{local_port}.json"));

    let direct_dns = detect_direct_dns_for_test(&snap.config.dns.direct_dns);
    let req = CoreRunRequest {
        flag: format!("urltest_{node_id}"),
        node_id: Some(node.id.clone()),
        local_socks_address: Some("127.0.0.1".into()),
        local_socks_port: Some(local_port),
        direct_dns_udp: Some(direct_dns),
        ..Default::default()
    };

    let generated = match adapter.generate_config(&req, snap) {
        Ok(g) => g,
        Err(e) => {
            return PingResult {
                node_id: node_id.into(),
                ok: false,
                rtt_ms: None,
                handshake_ms: None,
                status_code: None,
                error: Some(e.to_string()),
            };
        }
    };

    if let Err(e) = std::fs::write(&cfg_path, &generated.config_text) {
        return PingResult {
            node_id: node_id.into(),
            ok: false,
            rtt_ms: None,
            handshake_ms: None,
            status_code: None,
            error: Some(e.to_string()),
        };
    }

    let mut child = match Command::new(&bin)
        .args(adapter.run_args(&cfg_path))
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
    {
        Ok(c) => c,
        Err(e) => {
            let _ = std::fs::remove_file(&cfg_path);
            return PingResult {
                node_id: node_id.into(),
                ok: false,
                rtt_ms: None,
                handshake_ms: None,
                status_code: None,
                error: Some(format!("spawn {}: {e}", bin.display())),
            };
        }
    };

    // Wait briefly until local SOCKS port is listening
    for _ in 0..20 {
        if TcpStream::connect(("127.0.0.1", local_port)).await.is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    let curl_out = Command::new("curl")
        .args([
            "-I",
            "-s",
            "-k",
            "-o",
            "/dev/null",
            "-A",
            "Mozilla/5.0",
            "--connect-timeout",
            "4",
            "--max-time",
            "8",
            "-x",
            &format!("socks5h://127.0.0.1:{local_port}"),
            "-w",
            "%{http_code}:%{time_pretransfer}:%{time_starttransfer}",
            probe_url,
        ])
        .output()
        .await;

    let _ = child.kill().await;
    let _ = child.wait().await;
    let _ = std::fs::remove_file(&cfg_path);

    match curl_out {
        Ok(out) => {
            let text = String::from_utf8_lossy(&out.stdout);
            let (code, rtt_ms, handshake_ms) = parse_curl_metrics(&text);
            let ok = (200..400).contains(&code) && rtt_ms.is_some();
            PingResult {
                node_id: node_id.into(),
                ok,
                rtt_ms: ok.then(|| rtt_ms.unwrap_or(0)),
                handshake_ms: ok.then(|| handshake_ms.unwrap_or(0)),
                status_code: Some(code),
                error: if ok { None } else { Some(format!("HTTP {code}")) },
            }
        }
        Err(e) => PingResult {
            node_id: node_id.into(),
            ok: false,
            rtt_ms: None,
            handshake_ms: None,
            status_code: None,
            error: Some(e.to_string()),
        },
    }
}

/// Parse curl `-w "%{http_code}:%{time_pretransfer}:%{time_starttransfer}"` output.
/// Matches legacy PassWall formula: HTTP RTT = (starttransfer - pretransfer) * 1000 ms,
/// handshake = pretransfer * 1000 ms (excluding curl process startup overhead).
pub fn parse_curl_metrics(raw: &str) -> (u16, Option<u64>, Option<u64>) {
    let mut parts = raw.trim().split(':');
    let code = parts
        .next()
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    let pre = parts.next().and_then(|s| s.parse::<f64>().ok());
    let start = parts.next().and_then(|s| s.parse::<f64>().ok());
    match (pre, start) {
        (Some(p), Some(s)) if p >= 0.0 && s > 0.0 && s >= p => {
            let rtt = ((s - p) * 1000.0).round() as u64;
            let hs = (p * 1000.0).round() as u64;
            (code, Some(rtt.max(1)), Some(hs))
        }
        _ => (code, None, None),
    }
}

fn detect_direct_dns_for_test(fallback_dns: &str) -> (String, u16) {
    for candidate in [
        "/tmp/resolv.conf.d/resolv.conf.auto",
        "/tmp/resolv.conf.auto",
    ] {
        if let Ok(text) = std::fs::read_to_string(candidate) {
            for line in text.lines() {
                if let Some(ip) = line.trim().strip_prefix("nameserver ") {
                    let ip = ip.trim();
                    if let Ok(std::net::IpAddr::V4(v4)) = ip.parse::<std::net::IpAddr>() {
                        if !v4.is_loopback() {
                            return (v4.to_string(), 53);
                        }
                    }
                }
            }
        }
    }
    let raw = if fallback_dns.trim().is_empty() {
        "223.5.5.5"
    } else {
        fallback_dns.trim()
    };
    if let Some((h, p)) = raw.rsplit_once('#').or_else(|| raw.rsplit_once(':')) {
        if let Ok(port) = p.parse::<u16>() {
            return (h.to_string(), port);
        }
    }
    (raw.to_string(), 53)
}

fn pick_free_port() -> Option<u16> {
    let listener = TcpListener::bind(("127.0.0.1", 0)).ok()?;
    listener.local_addr().ok().map(|a| a.port())
}
