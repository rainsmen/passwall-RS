use pw_core::{CoreRunRequest, adapter_for};
use pw_model::{
    CoreType, DnsMode, DnsShunt, Protocol, RemoteDnsProtocol, Store, StoreSnapshot, TcpProxyWay,
    parse_dns_host_port,
};
use pw_net::conflict::{ConflictReport, detect_conflicts_for_table};
use pw_net::dns::{
    detect_local_dns, dnsmasq_supports_nftset, find_rule_file, prepare_domain_rule_files,
    render_chinadns_config, render_dnsmasq_config, render_dnsmasq_config_with_upstream,
    validate_dnsmasq_config, write_dnsmasq_manual_shunt_rules, write_dnsmasq_shunt_rules,
    write_vps_dns_bypass,
};
use pw_net::nft::{
    AppliedNetwork, NftRenderInput, TeardownReport, apply_nft, load_ip_list_file,
    render_nft_script, resolve_hosts_to_ips, teardown_applied,
};
use pw_sub::rules::ensure_geo_srs;
use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const MAX_WATCHDOG_RESTARTS: u32 = 10;
const STABLE_RESET_SECS: u64 = 60;
const MAX_BACKOFF_SECS: u64 = 30;
const HEALTH_CHECK_DELAY_MS: u64 = 120;
const CORE_CHECK_TIMEOUT_SECS: u64 = 15;
#[cfg(not(test))]
const PORT_PROBE_TIMEOUT_MS: u64 = 4000;
#[cfg(test)]
const TEST_PORT_PROBE_TIMEOUT_MS: u64 = 600;
const DEFAULT_TRIAL_WINDOW_SECS: u64 = 15;
const APPLIED_NET_MARKER: &str = "applied_net.json";

static GEN_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ServiceState {
    Stopped,
    Starting,
    Trial,
    Running,
    Degraded,
    Recovering,
    Failed,
}

impl ServiceState {
    pub fn is_running_compat(self) -> bool {
        matches!(
            self,
            Self::Trial | Self::Running | Self::Degraded | Self::Recovering
        )
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ManagedProcInfo {
    pub name: String,
    pub pid: u32,
    pub rss_kb: u64,
    pub restarts: u32,
    pub critical: bool,
    pub alive: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceStatus {
    pub version: String,
    pub running: bool,
    pub state: ServiceState,
    pub route_table: u32,
    pub active_node: Option<String>,
    pub configured_node: Option<String>,
    pub using_fallback: bool,
    pub trial_remaining_secs: Option<u64>,
    pub network_cleanup_pending: bool,
    pub active_core: Option<String>,
    pub reload_ms: Option<u64>,
    pub daemon_pid: u32,
    pub daemon_rss_kb: u64,
    pub processes: Vec<ManagedProcInfo>,
    pub conflicts: ConflictReport,
    pub last_error: Option<String>,
}

#[derive(Debug, Clone)]
pub struct ProcSpec {
    pub name: String,
    pub bin: PathBuf,
    pub args: Vec<String>,
    pub log_path: Option<PathBuf>,
    pub critical: bool,
}

#[derive(Debug, Clone)]
struct PreparedRuntime {
    gen_dir: PathBuf,
    run_dir: PathBuf,
    nft_path: PathBuf,
    ipv6_tproxy: bool,
    route_table: u32,
    node_id: String,
    node_remarks: String,
    core_name: String,
    log_file: PathBuf,
    specs: Vec<ProcSpec>,
    probe_tcp_ports: Vec<u16>,
    notes: Vec<String>,
    snapshot: StoreSnapshot,
}

struct TrialState {
    generation: u64,
    started_at: Instant,
    candidate: PreparedRuntime,
    previous_good: Option<PreparedRuntime>,
    previous_gen_dir: Option<PathBuf>,
}

struct ManagedProc {
    name: String,
    bin: PathBuf,
    args: Vec<String>,
    log_path: Option<PathBuf>,
    critical: bool,
    child: Child,
    restarts: u32,
    started_at: Instant,
    next_retry_at: Option<Instant>,
    dead: bool,
    exhausted: bool,
    last_exit: Option<String>,
}

struct RuntimeState {
    state: ServiceState,
    generation: u64,
    active_node: Option<String>,
    active_core: Option<String>,
    active_route_table: u32,
    using_fallback: bool,
    reload_ms: Option<u64>,
    last_error: Option<String>,
    procs: Vec<ManagedProc>,
    /// Last confirmed working runtime (NOT overwritten until a candidate passes the 15s trial window).
    last_good: Option<PreparedRuntime>,
    /// Active candidate currently undergoing trial stabilization.
    trial: Option<TrialState>,
    trial_window: Duration,
    active_gen_dir: Option<PathBuf>,
    applied_net: Option<AppliedNetwork>,
    /// Stable state directory under config store root (independent of user draft `run_dir` changes).
    state_dir: PathBuf,
    run_dir: PathBuf,
    log_file: PathBuf,
    /// Used in tests to disable real nft/ip shell commands.
    skip_network_ops: bool,
    /// Used in tests to require local TCP port readiness probes even when `skip_network_ops` is set.
    #[cfg(test)]
    force_port_probe: bool,
    /// Used in tests to simulate teardown failures.
    #[cfg(test)]
    fail_teardown_for_test: bool,
    #[cfg(test)]
    teardown_invocations: usize,
}

pub struct Supervisor {
    pub store: Store,
    runtime: Arc<StdMutex<RuntimeState>>,
    shutting_down: Arc<AtomicBool>,
    /// Set once any manual start/reload/stop/shutdown happens so delayed boot auto-start never overrides user Stop.
    manual_lifecycle_touched: Arc<AtomicBool>,
    /// Serializes start/reload/stop/shutdown/trial-rollback transitions without blocking read-only API requests.
    lifecycle_lock: Arc<tokio::sync::Mutex<()>>,
    /// Serializes read-modify-write mutations against Store files.
    store_lock: Arc<tokio::sync::Mutex<()>>,
}

impl Supervisor {
    pub fn new(store: Store) -> Self {
        let init_recover_err = store.recover_interrupted_tx().err().map(|e| e.to_string());
        let cfg = store.load_config().ok();
        let log_file = cfg
            .as_ref()
            .map(|c| PathBuf::from(&c.logging.log_file))
            .unwrap_or_else(|| PathBuf::from("/tmp/log/passwall-rs.log"));
        let run_dir = cfg
            .as_ref()
            .map(|c| PathBuf::from(&c.runtime.run_dir))
            .unwrap_or_else(|| PathBuf::from("/tmp/etc/passwall-rs"));
        let route_table = cfg
            .as_ref()
            .and_then(|c| c.forwarding.validated_route_table().ok())
            .unwrap_or(101);
        let state_dir = store.root().join(".runtime");
        let persisted_net = read_applied_net_marker(&state_dir)
            .or_else(|| read_applied_net_marker(&run_dir))
            .filter(AppliedNetwork::has_any);
        Self {
            store,
            runtime: Arc::new(StdMutex::new(RuntimeState {
                state: ServiceState::Stopped,
                generation: 0,
                active_node: None,
                active_core: None,
                active_route_table: route_table,
                using_fallback: false,
                reload_ms: None,
                last_error: init_recover_err,
                procs: Vec::new(),
                last_good: None,
                trial: None,
                trial_window: Duration::from_secs(DEFAULT_TRIAL_WINDOW_SECS),
                active_gen_dir: None,
                applied_net: persisted_net,
                state_dir,
                run_dir,
                log_file,
                skip_network_ops: false,
                #[cfg(test)]
                force_port_probe: false,
                #[cfg(test)]
                fail_teardown_for_test: false,
                #[cfg(test)]
                teardown_invocations: 0,
            })),
            shutting_down: Arc::new(AtomicBool::new(false)),
            manual_lifecycle_touched: Arc::new(AtomicBool::new(false)),
            lifecycle_lock: Arc::new(tokio::sync::Mutex::new(())),
            store_lock: Arc::new(tokio::sync::Mutex::new(())),
        }
    }

    /// Return `socks5h://127.0.0.1:<port>` when proxy service is running and the local SOCKS5 port
    /// accepts connections, allowing component/rule updates to accelerate through the active proxy.
    pub fn active_local_socks_proxy(&self) -> Option<String> {
        let (is_running, socks_port) = {
            let rt = self.runtime.lock().unwrap_or_else(|e| e.into_inner());
            let running = rt.state.is_running_compat();
            let port = rt
                .trial
                .as_ref()
                .map(|t| t.candidate.snapshot.config.node_socks_port)
                .or_else(|| rt.last_good.as_ref().map(|g| g.snapshot.config.node_socks_port))
                .unwrap_or(0);
            (running, port)
        };
        if !is_running || socks_port == 0 {
            return None;
        }
        let addr: SocketAddr = ([127, 0, 0, 1], socks_port).into();
        if TcpStream::connect_timeout(&addr, Duration::from_millis(200)).is_ok() {
            Some(format!("socks5h://127.0.0.1:{socks_port}"))
        } else {
            None
        }
    }

    pub fn store_lock(&self) -> &tokio::sync::Mutex<()> {
        &self.store_lock
    }

    pub fn begin_shutdown(&self) {
        self.shutting_down.store(true, Ordering::SeqCst);
    }

    pub fn is_shutting_down(&self) -> bool {
        self.shutting_down.load(Ordering::SeqCst)
    }

    pub fn append_log(&self, msg: &str) {
        let log_file = {
            let rt = self.runtime.lock().unwrap_or_else(|e| e.into_inner());
            rt.log_file.clone()
        };
        append_log_file(&log_file, msg);
    }

    pub fn read_logs(&self, max_lines: usize) -> String {
        let log_file = {
            let rt = self.runtime.lock().unwrap_or_else(|e| e.into_inner());
            rt.log_file.clone()
        };
        let Ok(text) = fs::read_to_string(&log_file) else {
            return String::new();
        };
        let lines: Vec<&str> = text.lines().collect();
        let start = lines.len().saturating_sub(max_lines);
        lines[start..].join("\n")
    }

    pub fn clear_logs(&self) {
        let log_file = {
            let rt = self.runtime.lock().unwrap_or_else(|e| e.into_inner());
            rt.log_file.clone()
        };
        let _ = fs::write(&log_file, "");
    }

    /// Snapshot current status without blocking the Tokio async executor:
    /// runs conflict detection and `/proc` inspection inside `spawn_blocking`.
    pub async fn status_async(&self) -> ServiceStatus {
        let (snapshot_meta, proc_metas, route_table, skip_net) = {
            let rt = self.runtime.lock().unwrap_or_else(|e| e.into_inner());
            let proc_metas: Vec<(String, u32, u32, bool, bool)> = rt
                .procs
                .iter()
                .map(|p| (p.name.clone(), p.child.id(), p.restarts, p.critical, !p.dead))
                .collect();
            let trial_remaining_secs = rt.trial.as_ref().map(|t| {
                rt.trial_window
                    .saturating_sub(Instant::now().saturating_duration_since(t.started_at))
                    .as_secs()
            });
            let network_cleanup_pending = !rt.state.is_running_compat()
                && rt.applied_net.as_ref().is_some_and(AppliedNetwork::has_any);
            (
                (
                    rt.state,
                    rt.active_node.clone(),
                    rt.using_fallback,
                    trial_remaining_secs,
                    network_cleanup_pending,
                    rt.active_core.clone(),
                    rt.reload_ms,
                    rt.last_error.clone(),
                ),
                proc_metas,
                rt.active_route_table,
                rt.skip_network_ops,
            )
        };
        let store = self.store.clone();

        tokio::task::spawn_blocking(move || {
            let (
                state,
                active_node,
                using_fallback,
                trial_remaining_secs,
                network_cleanup_pending,
                active_core,
                reload_ms,
                last_error,
            ) = snapshot_meta;
            let configured_node = store.load_config().ok().and_then(|c| c.node);
            let daemon_pid = std::process::id();
            let processes = proc_metas
                .into_iter()
                .map(|(name, pid, restarts, critical, alive)| ManagedProcInfo {
                    name,
                    pid,
                    rss_kb: if alive { read_proc_rss_kb(pid) } else { 0 },
                    restarts,
                    critical,
                    alive,
                })
                .collect();
            let conflicts = if skip_net {
                ConflictReport::default()
            } else {
                detect_conflicts_for_table(route_table)
            };
            ServiceStatus {
                version: env!("CARGO_PKG_VERSION").into(),
                running: state.is_running_compat(),
                state,
                route_table,
                active_node,
                configured_node,
                using_fallback,
                trial_remaining_secs,
                network_cleanup_pending,
                active_core,
                reload_ms,
                daemon_pid,
                daemon_rss_kb: read_proc_rss_kb(daemon_pid),
                processes,
                conflicts,
                last_error,
            }
        })
        .await
        .unwrap_or_else(|_| self.status_fast())
    }

    /// Lightweight in-memory status (skips external `nft`/`ip` conflict probes).
    pub fn status_fast(&self) -> ServiceStatus {
        let rt = self.runtime.lock().unwrap_or_else(|e| e.into_inner());
        let configured_node = self.store.load_config().ok().and_then(|c| c.node);
        let daemon_pid = std::process::id();
        let trial_remaining_secs = rt.trial.as_ref().map(|t| {
            rt.trial_window
                .saturating_sub(Instant::now().saturating_duration_since(t.started_at))
                .as_secs()
        });
        let network_cleanup_pending = !rt.state.is_running_compat()
            && rt.applied_net.as_ref().is_some_and(AppliedNetwork::has_any);
        let processes = rt
            .procs
            .iter()
            .map(|p| ManagedProcInfo {
                name: p.name.clone(),
                pid: p.child.id(),
                rss_kb: if !p.dead { read_proc_rss_kb(p.child.id()) } else { 0 },
                restarts: p.restarts,
                critical: p.critical,
                alive: !p.dead,
            })
            .collect();
        ServiceStatus {
            version: env!("CARGO_PKG_VERSION").into(),
            running: rt.state.is_running_compat(),
            state: rt.state,
            route_table: rt.active_route_table,
            active_node: rt.active_node.clone(),
            configured_node,
            using_fallback: rt.using_fallback,
            trial_remaining_secs,
            network_cleanup_pending,
            active_core: rt.active_core.clone(),
            reload_ms: rt.reload_ms,
            daemon_pid,
            daemon_rss_kb: read_proc_rss_kb(daemon_pid),
            processes,
            conflicts: ConflictReport::default(),
            last_error: rt.last_error.clone(),
        }
    }

    /// Stop all managed processes and remove only PassWall-RS's owned network resources & run dir
    /// inside `spawn_blocking`. Moves the owned lifecycle lock into the blocking task so canceling
    /// the outer future can never drop the lock prematurely.
    pub async fn stop_async(&self) -> Result<ServiceStatus, (String, ServiceStatus)> {
        self.manual_lifecycle_touched.store(true, Ordering::SeqCst);
        let guard = self.lifecycle_lock.clone().lock_owned().await;
        let runtime = self.runtime.clone();
        let res = tokio::task::spawn_blocking(move || {
            let _guard = guard;
            stop_inner(&runtime, true)
        })
        .await
        .map_err(|e| format!("stop task panicked: {e}"))
        .and_then(|r| r);
        let st = self.status_async().await;
        match res {
            Ok(()) => Ok(st),
            Err(err) => Err((err, st)),
        }
    }

    /// Coordinated daemon shutdown: blocks new reloads/watchdog respawns, waits for any in-flight
    /// lifecycle transition under `lifecycle_lock`, and performs final cleanup cleanly.
    pub async fn shutdown_async(&self) -> Result<(), String> {
        self.manual_lifecycle_touched.store(true, Ordering::SeqCst);
        self.begin_shutdown();
        let guard = self.lifecycle_lock.clone().lock_owned().await;
        let runtime = self.runtime.clone();
        tokio::task::spawn_blocking(move || {
            let _guard = guard;
            stop_inner(&runtime, true)
        })
        .await
        .map_err(|e| format!("shutdown task panicked: {e}"))?
    }

    /// Two-phase non-destructive start / reload.
    pub async fn start_or_reload_async(&self) -> Result<ServiceStatus, String> {
        self.manual_lifecycle_touched.store(true, Ordering::SeqCst);
        self.start_or_reload_with_fallback(false).await
    }

    /// Daemon boot auto-start (Option A): recovers any interrupted transaction first, then if
    /// enabled in current config or persisted `last_good`, tries current draft first and
    /// automatically falls back to persisted `last_good` on failure.
    /// Cancelled automatically if any manual lifecycle action (e.g. Stop) occurred before boot finished.
    pub async fn auto_start_async(&self) -> Result<Option<ServiceStatus>, String> {
        if self.is_shutting_down() || self.manual_lifecycle_touched.load(Ordering::SeqCst) {
            return Ok(None);
        }
        let store = self.store.clone();
        let should_autostart = tokio::task::spawn_blocking(move || -> Result<bool, String> {
            store
                .recover_interrupted_tx()
                .map_err(|e| format!("failed to recover interrupted config transaction: {e}"))?;
            match store.load_config() {
                Ok(cfg) => Ok(cfg.enabled),
                Err(_) => Ok(store
                    .load_last_good_snapshot()
                    .ok()
                    .flatten()
                    .is_some_and(|s| s.config.enabled)),
            }
        })
        .await
        .map_err(|e| format!("auto-start check panicked: {e}"))??;

        if !should_autostart || self.manual_lifecycle_touched.load(Ordering::SeqCst) {
            return Ok(None);
        }
        self.start_or_reload_internal(true, true).await
    }

    /// Start or reload, optionally falling back to persisted `.snapshots/last_good` on cold-start failure.
    pub async fn start_or_reload_with_fallback(
        &self,
        allow_persisted_fallback: bool,
    ) -> Result<ServiceStatus, String> {
        self.start_or_reload_internal(allow_persisted_fallback, false)
            .await
            .map(|opt| opt.expect("non-autostart always returns ServiceStatus"))
    }

    async fn start_or_reload_internal(
        &self,
        allow_persisted_fallback: bool,
        abort_if_manual_touched: bool,
    ) -> Result<Option<ServiceStatus>, String> {
        if self.is_shutting_down() {
            return Err("daemon is shutting down".into());
        }
        if abort_if_manual_touched && self.manual_lifecycle_touched.load(Ordering::SeqCst) {
            return Ok(None);
        }
        let guard = self.lifecycle_lock.clone().lock_owned().await;
        if self.is_shutting_down() {
            return Err("daemon is shutting down".into());
        }
        if abort_if_manual_touched && self.manual_lifecycle_touched.load(Ordering::SeqCst) {
            return Ok(None);
        }
        let store = self.store.clone();
        let runtime = self.runtime.clone();
        let shutting_down = self.shutting_down.clone();

        let res = tokio::task::spawn_blocking(move || {
            let _guard = guard;
            start_or_reload_blocking(&store, &runtime, &shutting_down, allow_persisted_fallback)
        })
        .await
        .map_err(|e| format!("service task panicked: {e}"))?;

        res?;
        Ok(Some(self.status_async().await))
    }

    /// Periodic watchdog tick serialized safely against start/reload/stop/shutdown via owned `lifecycle_lock`.
    /// Skips this tick if a manual lifecycle transition is currently in progress.
    pub async fn watchdog_tick_async(&self) {
        if self.is_shutting_down() {
            return;
        }
        let Ok(guard) = self.lifecycle_lock.clone().try_lock_owned() else {
            return;
        };
        if self.is_shutting_down() {
            return;
        }
        let runtime = self.runtime.clone();
        let store = self.store.clone();
        let shutting_down = self.shutting_down.clone();
        let _ = tokio::task::spawn_blocking(move || {
            let _guard = guard;
            watchdog_tick_blocking(&store, &runtime, &shutting_down, Instant::now());
        })
        .await;
    }

    /// Periodic watchdog check with exponential backoff, stable-run reset,
    /// trial promotion / delayed-crash rollback, and fail-open teardown.
    #[cfg(test)]
    pub fn watchdog_tick_at(&self, now: Instant) {
        watchdog_tick_blocking(&self.store, &self.runtime, &self.shutting_down, now);
    }

    #[cfg(test)]
    pub(crate) fn enable_test_mode(&self) {
        let mut rt = self.runtime.lock().unwrap_or_else(|e| e.into_inner());
        rt.skip_network_ops = true;
    }

    #[cfg(test)]
    pub(crate) fn set_trial_window_for_test(&self, dur: Duration) {
        let mut rt = self.runtime.lock().unwrap_or_else(|e| e.into_inner());
        rt.trial_window = dur;
    }

    #[cfg(test)]
    pub(crate) fn set_force_port_probe_for_test(&self, enabled: bool) {
        let mut rt = self.runtime.lock().unwrap_or_else(|e| e.into_inner());
        rt.force_port_probe = enabled;
    }

    #[cfg(test)]
    pub(crate) fn set_fail_teardown_for_test(&self, fail: bool) {
        let mut rt = self.runtime.lock().unwrap_or_else(|e| e.into_inner());
        rt.fail_teardown_for_test = fail;
    }

    #[cfg(test)]
    pub(crate) fn inject_applied_net_for_test(&self, applied: AppliedNetwork) {
        let mut rt = self.runtime.lock().unwrap_or_else(|e| e.into_inner());
        write_applied_net_marker(&rt.state_dir, &applied);
        write_applied_net_marker(&rt.run_dir, &applied);
        rt.applied_net = Some(applied);
    }

    #[cfg(test)]
    pub(crate) fn teardown_invocation_count(&self) -> usize {
        self.runtime
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .teardown_invocations
    }

    #[cfg(test)]
    pub(crate) fn inject_running_proc_for_test(
        &self,
        name: &str,
        bin: PathBuf,
        args: Vec<String>,
        critical: bool,
        restarts: u32,
        started_at: Instant,
    ) {
        let child = spawn_process(&bin, &args, None).expect("spawn test child");
        let mut rt = self.runtime.lock().unwrap_or_else(|e| e.into_inner());
        rt.state = ServiceState::Running;
        rt.active_node = Some("test_node".into());
        rt.active_core = Some("Tachyon".into());
        rt.procs.push(ManagedProc {
            name: name.into(),
            bin,
            args,
            log_path: None,
            critical,
            child,
            restarts,
            started_at,
            next_retry_at: None,
            dead: false,
            exhausted: false,
            last_exit: None,
        });
    }
}

fn execute_teardown(
    applied: &AppliedNetwork,
    skip_net: bool,
    #[cfg(test)] fail_for_test: bool,
) -> TeardownReport {
    #[cfg(test)]
    if fail_for_test {
        return TeardownReport {
            remaining: applied.clone(),
            errors: vec!["injected teardown failure".into()],
            cleaned_count: 0,
            not_found_count: 0,
        };
    }
    if skip_net {
        return TeardownReport {
            remaining: AppliedNetwork {
                route_table: applied.route_table,
                nft_table_created: false,
                v4_rule_added: false,
                v4_route_added: false,
                v6_rule_added: false,
                v6_route_added: false,
            },
            errors: Vec::new(),
            cleaned_count: 0,
            not_found_count: 0,
        };
    }
    teardown_applied(applied)
}

fn watchdog_tick_blocking(
    store: &Store,
    runtime: &Arc<StdMutex<RuntimeState>>,
    shutting_down: &Arc<AtomicBool>,
    now: Instant,
) {
    if shutting_down.load(Ordering::SeqCst) {
        return;
    }

    let mut logs: Vec<String> = Vec::new();
    let mut teardown_net: Option<(AppliedNetwork, PathBuf, bool)> = None;
    #[cfg(test)]
    let fail_td_test;
    let mut procs_to_kill: Vec<ManagedProc> = Vec::new();
    let mut gen_dir_to_clean: Option<PathBuf> = None;
    let mut trial_to_promote: Option<(u64, PreparedRuntime, Option<PathBuf>)> = None;
    let mut trial_failed_rollback: Option<(
        String,
        Vec<ManagedProc>,
        Option<AppliedNetwork>,
        PathBuf,
        Option<PathBuf>,
        Option<PreparedRuntime>,
        bool,
        bool,
    )> = None;
    let log_file: PathBuf;

    {
        let mut rt = runtime.lock().unwrap_or_else(|e| e.into_inner());
        log_file = rt.log_file.clone();
        if !rt.state.is_running_compat() {
            return;
        }
        #[cfg(test)]
        {
            fail_td_test = rt.fail_teardown_for_test;
        }

        // First: inspect active Trial candidate (if any) BEFORE regular watchdog respawning!
        if rt.trial.is_some() {
            let mut trial_crash: Option<String> = None;
            let mut all_critical_alive = true;
            for proc in &mut rt.procs {
                if !proc.critical {
                    continue;
                }
                if proc.dead {
                    all_critical_alive = false;
                    trial_crash = Some(format!(
                        "{} exited ({})",
                        proc.name,
                        proc.last_exit.as_deref().unwrap_or("dead")
                    ));
                    break;
                }
                match proc.child.try_wait() {
                    Ok(Some(status)) => {
                        proc.dead = true;
                        proc.last_exit = Some(status.to_string());
                        all_critical_alive = false;
                        trial_crash = Some(format!("{} exited ({status})", proc.name));
                        break;
                    }
                    Ok(None) => {}
                    Err(e) => {
                        all_critical_alive = false;
                        trial_crash = Some(format!("{} try_wait failed: {e}", proc.name));
                        break;
                    }
                }
            }

            if let Some(crash_reason) = trial_crash {
                // Candidate crashed during the 15s trial window: roll back to confirmed `last_good`!
                let trial = rt.trial.take().unwrap();
                let procs: Vec<ManagedProc> = rt.procs.drain(..).collect();
                let net = rt.applied_net.take();
                let cand_gen_dir = rt.active_gen_dir.take();
                let run_dir = rt.run_dir.clone();
                let skip_net = rt.skip_network_ops;
                #[cfg(test)]
                let force_probe = rt.force_port_probe;
                #[cfg(not(test))]
                let force_probe = false;
                rt.state = ServiceState::Recovering;
                trial_failed_rollback = Some((
                    format!(
                        "Candidate node '{}' failed during trial window ({crash_reason})",
                        trial.candidate.node_remarks
                    ),
                    procs,
                    net,
                    run_dir,
                    cand_gen_dir,
                    trial.previous_good,
                    skip_net,
                    force_probe,
                ));
            } else if all_critical_alive {
                let trial_elapsed = rt
                    .trial
                    .as_ref()
                    .is_some_and(|t| now.saturating_duration_since(t.started_at) >= rt.trial_window);
                if trial_elapsed {
                    let trial = rt.trial.as_ref().unwrap();
                    if trial.generation == rt.generation {
                        trial_to_promote = Some((
                            trial.generation,
                            trial.candidate.clone(),
                            trial.previous_gen_dir.clone(),
                        ));
                    }
                }
            }
        }

        // Only run normal watchdog backoff/respawn when NOT in trial rollback AND NOT in active trial
        // (prevents duplicate `try_wait()` within the same tick from promoting a just-exited trial candidate)
        if trial_failed_rollback.is_none() && rt.trial.is_none() {
            let mut critical_exhausted: Option<String> = None;
            let mut any_recovering = false;
            let mut any_degraded = false;

            for proc in &mut rt.procs {
                if proc.exhausted {
                    if !proc.critical {
                        any_degraded = true;
                    }
                    continue;
                }

                if !proc.dead {
                    match proc.child.try_wait() {
                        Ok(Some(status)) => {
                            proc.dead = true;
                            proc.last_exit = Some(status.to_string());
                            if proc.restarts >= MAX_WATCHDOG_RESTARTS {
                                proc.exhausted = true;
                                let msg = format!(
                                    "Watchdog: {} exited ({status}), max restart limit ({MAX_WATCHDOG_RESTARTS}) reached.",
                                    proc.name
                                );
                                logs.push(msg.clone());
                                if proc.critical {
                                    critical_exhausted = Some(msg);
                                } else {
                                    any_degraded = true;
                                }
                                continue;
                            }
                            let backoff = compute_backoff_secs(proc.restarts);
                            proc.next_retry_at = Some(now + Duration::from_secs(backoff));
                            logs.push(format!(
                                "Watchdog: {} exited ({status}), scheduling restart #{} in {}s...",
                                proc.name,
                                proc.restarts + 1,
                                backoff
                            ));
                            if proc.critical {
                                any_recovering = true;
                            } else {
                                any_degraded = true;
                            }
                        }
                        Ok(None) => {
                            if proc.restarts > 0
                                && now.duration_since(proc.started_at)
                                    >= Duration::from_secs(STABLE_RESET_SECS)
                            {
                                logs.push(format!(
                                    "Watchdog: {} stable for {}s, resetting restart counter (was {}).",
                                    proc.name, STABLE_RESET_SECS, proc.restarts
                                ));
                                proc.restarts = 0;
                            }
                        }
                        Err(e) => {
                            logs.push(format!("Watchdog: try_wait failed for {}: {e}", proc.name));
                        }
                    }
                } else if let Some(retry_at) = proc.next_retry_at {
                    if now >= retry_at {
                        if shutting_down.load(Ordering::SeqCst) {
                            break;
                        }
                        proc.restarts += 1;
                        match spawn_process(&proc.bin, &proc.args, proc.log_path.as_deref()) {
                            Ok(child) => {
                                proc.child = child;
                                proc.dead = false;
                                proc.started_at = now;
                                proc.next_retry_at = None;
                                logs.push(format!(
                                    "Watchdog: restarted {} (attempt {}/{MAX_WATCHDOG_RESTARTS}, pid {}).",
                                    proc.name,
                                    proc.restarts,
                                    proc.child.id()
                                ));
                            }
                            Err(e) => {
                                if proc.restarts >= MAX_WATCHDOG_RESTARTS {
                                    proc.exhausted = true;
                                    proc.next_retry_at = None;
                                    let msg = format!(
                                        "Watchdog: {} failed to respawn ({e}), max restart limit ({MAX_WATCHDOG_RESTARTS}) reached.",
                                        proc.name
                                    );
                                    logs.push(msg.clone());
                                    if proc.critical {
                                        critical_exhausted = Some(msg);
                                    } else {
                                        any_degraded = true;
                                    }
                                } else {
                                    let backoff = compute_backoff_secs(proc.restarts);
                                    proc.next_retry_at = Some(now + Duration::from_secs(backoff));
                                    logs.push(format!(
                                        "Watchdog: failed to respawn {} ({e}), retry #{} in {}s...",
                                        proc.name,
                                        proc.restarts + 1,
                                        backoff
                                    ));
                                    if proc.critical {
                                        any_recovering = true;
                                    } else {
                                        any_degraded = true;
                                    }
                                }
                            }
                        }
                    } else if proc.critical {
                        any_recovering = true;
                    } else {
                        any_degraded = true;
                    }
                }
            }

            if let Some(reason) = critical_exhausted {
                rt.state = ServiceState::Failed;
                rt.last_error = Some(reason);
                procs_to_kill = rt.procs.drain(..).collect();
                gen_dir_to_clean = rt.active_gen_dir.take();
                rt.trial = None;
                rt.last_good = None;
                if let Some(applied) = rt.applied_net.take() {
                    teardown_net = Some((applied, rt.run_dir.clone(), rt.skip_network_ops));
                }
                logs.push(
                    "Watchdog: critical service failed permanently; tearing down PassWall-RS nftables/policy routes to restore direct network connectivity."
                        .into(),
                );
            } else if any_recovering {
                rt.state = ServiceState::Recovering;
            } else if any_degraded {
                rt.state = ServiceState::Degraded;
            } else if rt.trial.is_some() {
                rt.state = ServiceState::Trial;
            } else {
                rt.state = ServiceState::Running;
            }
        }
    }

    // Handle Trial delayed-crash rollback outside mutex
    if let Some((reason, bad_procs, bad_net, run_dir, cand_gen_dir, prev_good_opt, skip_net, force_probe)) =
        trial_failed_rollback
    {
        append_log_file(&log_file, &format!("Watchdog: {reason}; rolling back..."));
        kill_all_procs(bad_procs);
        let state_dir = store.root().join(".runtime");
        let mut residual_net: Option<AppliedNetwork> = None;
        if let Some(applied) = bad_net {
            let td = execute_teardown(
                &applied,
                skip_net,
                #[cfg(test)]
                fail_td_test,
            );
            if td.is_clean() {
                clear_applied_net_marker(&state_dir);
                clear_applied_net_marker(&run_dir);
            } else {
                write_applied_net_marker(&state_dir, &td.remaining);
                write_applied_net_marker(&run_dir, &td.remaining);
                residual_net = Some(td.remaining.clone());
                {
                    let mut rt = runtime.lock().unwrap_or_else(|e| e.into_inner());
                    rt.applied_net = Some(td.remaining);
                }
                append_log_file(
                    &log_file,
                    &format!("Warning: incomplete network cleanup during trial rollback: {}", td.errors.join(" | ")),
                );
            }
        }
        if let Some(gd) = cand_gen_dir {
            let _ = fs::remove_dir_all(gd);
        }

        if shutting_down.load(Ordering::SeqCst) {
            return;
        }

        // Prefer in-memory `previous_good`; otherwise fall back to persisted `.snapshots/last_good`
        let rollback_target = match prev_good_opt {
            Some(prev) if prev.gen_dir.is_dir() => Some(prev),
            _ => store
                .load_last_good_snapshot()
                .ok()
                .flatten()
                .and_then(|snap| {
                    prepare_candidate_from_snapshot(&snap, skip_net, force_probe, shutting_down).ok()
                }),
        };

        if let Some(prev) = rollback_target {
            let incompatible_residual = residual_net
                .as_ref()
                .is_some_and(|r| r.has_any() && r.route_table != prev.route_table);
            if incompatible_residual {
                let msg = format!(
                    "{reason}; skipped automatic rollback because previous route table {} has uncleaned network rules.",
                    residual_net.as_ref().map(|r| r.route_table).unwrap_or(0)
                );
                let _ = fs::remove_dir_all(&prev.gen_dir);
                let mut rt = runtime.lock().unwrap_or_else(|e| e.into_inner());
                rt.state = ServiceState::Failed;
                rt.active_node = None;
                rt.active_core = None;
                rt.using_fallback = false;
                rt.last_good = None;
                rt.last_error = Some(msg.clone());
                rt.trial = None;
                append_log_file(&log_file, &msg);
                return;
            }
            match activate_runtime(&prev, skip_net, force_probe, shutting_down) {
                Ok((restored_procs, restored_net)) => {
                    let merged_net = merge_same_table_net(residual_net, restored_net);
                    if let Some(ref applied) = merged_net {
                        write_applied_net_marker(&state_dir, applied);
                        write_applied_net_marker(&prev.run_dir, applied);
                    }
                    if prev.run_dir != run_dir {
                        clear_applied_net_marker(&run_dir);
                    }
                    let msg = format!(
                        "{reason}; automatically rolled back to previous valid node '{}'.",
                        prev.node_remarks
                    );
                    let prev_log = prev.log_file.clone();
                    {
                        let mut rt = runtime.lock().unwrap_or_else(|e| e.into_inner());
                        rt.procs = restored_procs;
                        rt.state = ServiceState::Running;
                        rt.active_node = Some(prev.node_id.clone());
                        rt.active_core = Some(prev.core_name.clone());
                        rt.active_route_table = prev.route_table;
                        rt.run_dir = prev.run_dir.clone();
                        rt.log_file = prev.log_file.clone();
                        rt.using_fallback = true;
                        rt.last_error = Some(msg.clone());
                        rt.active_gen_dir = Some(prev.gen_dir.clone());
                        rt.applied_net = merged_net;
                        rt.last_good = Some(prev);
                        rt.trial = None;
                    }
                    append_log_file(&prev_log, &msg);
                }
                Err((rb_err, rb_remaining)) => {
                    if let Some(rem) = merge_same_table_net(residual_net.clone(), rb_remaining) {
                        write_applied_net_marker(&state_dir, &rem);
                        write_applied_net_marker(&prev.run_dir, &rem);
                        let mut rt = runtime.lock().unwrap_or_else(|e| e.into_inner());
                        rt.run_dir = prev.run_dir.clone();
                        rt.applied_net = Some(rem);
                    }
                    let _ = fs::remove_dir_all(&prev.gen_dir);
                    let msg = format!("{reason}; automatic rollback also failed ({rb_err}).");
                    {
                        let mut rt = runtime.lock().unwrap_or_else(|e| e.into_inner());
                        rt.state = ServiceState::Failed;
                        rt.active_node = None;
                        rt.active_core = None;
                        rt.using_fallback = false;
                        rt.last_good = None;
                        rt.last_error = Some(msg.clone());
                        rt.trial = None;
                    }
                    append_log_file(&log_file, &msg);
                }
            }
        } else {
            let msg = format!("{reason}; no previous valid snapshot available for rollback.");
            {
                let mut rt = runtime.lock().unwrap_or_else(|e| e.into_inner());
                rt.state = ServiceState::Failed;
                rt.active_node = None;
                rt.active_core = None;
                rt.using_fallback = false;
                rt.last_error = Some(msg.clone());
                rt.trial = None;
            }
            append_log_file(&log_file, &msg);
        }
        return;
    }

    // Handle Trial promotion once the candidate stays healthy across the entire trial window.
    // Re-verify every critical process is STILL alive right before persisting `last_good` (issue 10).
    if let Some((trial_gen, candidate, prev_gen_dir)) = trial_to_promote {
        if !shutting_down.load(Ordering::SeqCst) {
            let still_healthy = {
                let mut rt = runtime.lock().unwrap_or_else(|e| e.into_inner());
                if rt.generation != trial_gen
                    || !rt.trial.as_ref().is_some_and(|t| t.generation == trial_gen)
                {
                    false
                } else {
                    let mut ok = true;
                    for proc in &mut rt.procs {
                        if !proc.critical {
                            continue;
                        }
                        if proc.dead {
                            ok = false;
                            break;
                        }
                        if let Ok(Some(st)) = proc.child.try_wait() {
                            proc.dead = true;
                            proc.last_exit = Some(st.to_string());
                            ok = false;
                            break;
                        }
                    }
                    ok
                }
            };
            if !still_healthy {
                // Candidate died right at the promotion boundary; next tick (or immediate check) rolls back.
                return;
            }

            let save_res = store.save_last_good_snapshot_if_changed(&candidate.snapshot);
            let persist_err = save_res.as_ref().err().map(|e| {
                format!("Warning: trial passed for '{}', but failed to persist last_good: {e}", candidate.node_remarks)
            });
            let mut promoted = false;
            {
                let mut rt = runtime.lock().unwrap_or_else(|e| e.into_inner());
                if rt.generation == trial_gen
                    && rt.trial.as_ref().is_some_and(|t| t.generation == trial_gen)
                    && !shutting_down.load(Ordering::SeqCst)
                {
                    rt.trial = None;
                    rt.last_good = Some(candidate.clone());
                    if rt.state == ServiceState::Trial {
                        rt.state = ServiceState::Running;
                    }
                    if let Some(ref pe) = persist_err {
                        rt.last_error = Some(pe.clone());
                    }
                    promoted = true;
                }
            }
            if promoted {
                match save_res {
                    Ok(written) => {
                        append_log_file(
                            &log_file,
                            &format!(
                                "Trial passed for node '{}'; promoted to last_good ({}).",
                                candidate.node_remarks,
                                if written { "persisted" } else { "unchanged, skipped flash write" }
                            ),
                        );
                        if let Some(old_dir) = prev_gen_dir {
                            if old_dir != candidate.gen_dir {
                                let _ = fs::remove_dir_all(old_dir);
                            }
                        }
                        cleanup_stale_gen_dirs(&candidate.run_dir, Some(&candidate.gen_dir));
                    }
                    Err(e) => {
                        // Issue 20: Expose persistence error via status & retain previous gen_dir until persisted
                        append_log_file(
                            &log_file,
                            &format!("Warning: trial passed but failed to persist last_good: {e}"),
                        );
                    }
                }
            }
        }
    }

    // Perform blocking kill/wait, network teardown, and gen_dir cleanup outside the state mutex
    for mut proc in procs_to_kill {
        let _ = proc.child.kill();
        let _ = proc.child.wait();
    }
    if let Some((applied, run_dir, skip_net)) = teardown_net {
        let state_dir = store.root().join(".runtime");
        let td = execute_teardown(
            &applied,
            skip_net,
            #[cfg(test)]
            fail_td_test,
        );
        if td.is_clean() {
            clear_applied_net_marker(&state_dir);
            clear_applied_net_marker(&run_dir);
        } else {
            write_applied_net_marker(&state_dir, &td.remaining);
            write_applied_net_marker(&run_dir, &td.remaining);
            let err_msg = format!(
                "Processes stopped, but network cleanup incomplete: {}",
                td.errors.join(" | ")
            );
            {
                let mut rt = runtime.lock().unwrap_or_else(|e| e.into_inner());
                rt.applied_net = Some(td.remaining);
                rt.last_error = Some(err_msg.clone());
            }
            logs.push(err_msg);
        }
    }
    if let Some(gd) = gen_dir_to_clean {
        let _ = fs::remove_dir_all(gd);
    }
    for line in logs {
        append_log_file(&log_file, &line);
    }
}

pub fn compute_backoff_secs(restarts: u32) -> u64 {
    (1u64 << restarts.min(5)).min(MAX_BACKOFF_SECS)
}

fn merge_same_table_net(
    a: Option<AppliedNetwork>,
    b: Option<AppliedNetwork>,
) -> Option<AppliedNetwork> {
    match (a, b) {
        (Some(mut x), Some(y)) if x.route_table == y.route_table => {
            x.nft_table_created |= y.nft_table_created;
            x.v4_rule_added |= y.v4_rule_added;
            x.v4_route_added |= y.v4_route_added;
            x.v6_rule_added |= y.v6_rule_added;
            x.v6_route_added |= y.v6_route_added;
            Some(x)
        }
        (Some(x), _) if x.has_any() => Some(x),
        (_, Some(y)) if y.has_any() => Some(y),
        _ => None,
    }
}

fn read_applied_net_marker(dir: &Path) -> Option<AppliedNetwork> {
    let text = fs::read_to_string(dir.join(APPLIED_NET_MARKER)).ok()?;
    serde_json::from_str(&text).ok()
}

fn write_applied_net_marker(dir: &Path, applied: &AppliedNetwork) {
    let _ = fs::create_dir_all(dir);
    if let Ok(bytes) = serde_json::to_vec(applied) {
        let _ = pw_model::store::write_atomic(&dir.join(APPLIED_NET_MARKER), &bytes);
    }
}

fn clear_applied_net_marker(dir: &Path) {
    let _ = fs::remove_file(dir.join(APPLIED_NET_MARKER));
}

/// Remove any leftover `gen_*` directories in `run_dir` except `keep_dir` (if any).
fn cleanup_stale_gen_dirs(run_dir: &Path, keep_dir: Option<&Path>) {
    let Ok(entries) = fs::read_dir(run_dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        let is_gen = path
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.starts_with("gen_"));
        if !is_gen {
            continue;
        }
        if keep_dir.is_some_and(|k| k == path) {
            continue;
        }
        let _ = fs::remove_dir_all(&path);
    }
}

fn stop_inner(
    runtime: &Arc<StdMutex<RuntimeState>>,
    clear_last_good: bool,
) -> Result<(), String> {
    #[cfg(test)]
    let fail_td_test;
    let (procs, owned_net, gen_dirs_to_clean, state_dir, run_dir, skip_net, log_file, had_anything) = {
        let mut rt = runtime.lock().unwrap_or_else(|e| e.into_inner());
        rt.generation = rt.generation.wrapping_add(1);
        let procs: Vec<ManagedProc> = rt.procs.drain(..).collect();
        let mut gen_dirs = Vec::new();
        if let Some(d) = rt.active_gen_dir.take() {
            gen_dirs.push(d);
        }
        if let Some(t) = rt.trial.take() {
            if let Some(prev_gd) = t.previous_gen_dir {
                if !gen_dirs.contains(&prev_gd) {
                    gen_dirs.push(prev_gd);
                }
            }
            if !gen_dirs.contains(&t.candidate.gen_dir) {
                gen_dirs.push(t.candidate.gen_dir);
            }
        }
        if clear_last_good {
            if let Some(prev) = rt.last_good.take() {
                if !gen_dirs.contains(&prev.gen_dir) {
                    gen_dirs.push(prev.gen_dir);
                }
            }
        }
        // Only tear down network resources we actually own (in-memory, stable state_dir, or legacy run_dir)
        let owned_net = rt
            .applied_net
            .take()
            .or_else(|| read_applied_net_marker(&rt.state_dir))
            .or_else(|| read_applied_net_marker(&rt.run_dir));
        let had_anything = !procs.is_empty()
            || owned_net.as_ref().is_some_and(AppliedNetwork::has_any)
            || !gen_dirs.is_empty();
        rt.state = ServiceState::Stopped;
        rt.active_node = None;
        rt.active_core = None;
        rt.using_fallback = false;
        #[cfg(test)]
        {
            fail_td_test = rt.fail_teardown_for_test;
            if owned_net.as_ref().is_some_and(AppliedNetwork::has_any) {
                rt.teardown_invocations += 1;
            }
        }
        (
            procs,
            owned_net,
            gen_dirs,
            rt.state_dir.clone(),
            rt.run_dir.clone(),
            rt.skip_network_ops,
            rt.log_file.clone(),
            had_anything,
        )
    };

    if !had_anything {
        // Nothing was ever started or left behind; do NOT emit any nft/ip delete commands.
        return Ok(());
    }

    append_log_file(&log_file, "Stopping passwall-rs services...");
    kill_all_procs(procs);

    let mut teardown_err: Option<String> = None;
    if let Some(applied) = owned_net {
        if applied.has_any() {
            let td = execute_teardown(
                &applied,
                skip_net,
                #[cfg(test)]
                fail_td_test,
            );
            if td.is_clean() {
                clear_applied_net_marker(&state_dir);
                clear_applied_net_marker(&run_dir);
            } else {
                write_applied_net_marker(&state_dir, &td.remaining);
                write_applied_net_marker(&run_dir, &td.remaining);
                let msg = format!(
                    "Processes stopped, but network cleanup incomplete (retry Stop to clean remaining rules): {}",
                    td.errors.join(" | ")
                );
                {
                    let mut rt = runtime.lock().unwrap_or_else(|e| e.into_inner());
                    rt.applied_net = Some(td.remaining);
                    rt.state = ServiceState::Failed;
                    rt.last_error = Some(msg.clone());
                }
                teardown_err = Some(msg);
            }
        } else {
            clear_applied_net_marker(&state_dir);
            clear_applied_net_marker(&run_dir);
        }
    }

    for gd in gen_dirs_to_clean {
        let _ = fs::remove_dir_all(gd);
    }
    cleanup_stale_gen_dirs(&run_dir, None);

    if let Some(err) = teardown_err {
        append_log_file(&log_file, &err);
        return Err(err);
    }

    {
        let mut rt = runtime.lock().unwrap_or_else(|e| e.into_inner());
        rt.last_error = None;
    }
    append_log_file(&log_file, "Stopped passwall-rs cleanly.");
    Ok(())
}

fn start_or_reload_blocking(
    store: &Store,
    runtime: &Arc<StdMutex<RuntimeState>>,
    shutting_down: &Arc<AtomicBool>,
    allow_persisted_fallback: bool,
) -> Result<(), String> {
    if shutting_down.load(Ordering::SeqCst) {
        return Err("daemon is shutting down".into());
    }
    let state_dir = store.root().join(".runtime");
    let t0 = Instant::now();
    #[cfg(test)]
    let (skip_net, force_probe, fail_td_test, prev_log_file, current_run_dir, trial_window) = {
        let rt = runtime.lock().unwrap_or_else(|e| e.into_inner());
        (
            rt.skip_network_ops,
            rt.force_port_probe,
            rt.fail_teardown_for_test,
            rt.log_file.clone(),
            rt.run_dir.clone(),
            rt.trial_window,
        )
    };
    #[cfg(not(test))]
    let (skip_net, force_probe, prev_log_file, current_run_dir, trial_window) = {
        let rt = runtime.lock().unwrap_or_else(|e| e.into_inner());
        (
            rt.skip_network_ops,
            false,
            rt.log_file.clone(),
            rt.run_dir.clone(),
            rt.trial_window,
        )
    };

    // Phase A: Load & pre-validate candidate from disk BEFORE stopping any running service.
    let mut using_fallback = false;
    let mut fallback_reason: Option<String> = None;

    let prepared = match prepare_candidate_from_store(store, skip_net, force_probe, shutting_down) {
        Ok(p) => p,
        Err(draft_err) => {
            let is_running_now = {
                let rt = runtime.lock().unwrap_or_else(|e| e.into_inner());
                rt.state.is_running_compat()
            };
            if allow_persisted_fallback && !is_running_now {
                if let Ok(Some(lg_snap)) = store.load_last_good_snapshot() {
                    match prepare_candidate_from_snapshot(
                        &lg_snap,
                        skip_net,
                        force_probe,
                        shutting_down,
                    ) {
                        Ok(lg_prepared) => {
                            using_fallback = true;
                            fallback_reason = Some(format!(
                                "Current config failed ({draft_err}); automatically restored last valid snapshot (node '{}').",
                                lg_prepared.node_remarks
                            ));
                            lg_prepared
                        }
                        Err(lg_err) => {
                            let msg = format!(
                                "Current config failed ({draft_err}); persisted last-good fallback also failed ({lg_err})."
                            );
                            record_preflight_error(runtime, &msg);
                            return Err(msg);
                        }
                    }
                } else {
                    record_preflight_error(runtime, &draft_err);
                    return Err(draft_err);
                }
            } else {
                record_preflight_error(runtime, &draft_err);
                return Err(draft_err);
            }
        }
    };

    if shutting_down.load(Ordering::SeqCst) {
        let _ = fs::remove_dir_all(&prepared.gen_dir);
        return Err("daemon is shutting down".into());
    }

    for note in &prepared.notes {
        append_log_file(&prepared.log_file, note);
    }

    // Phase B: Take down ONLY owned previous runtime/resources, activate candidate,
    // and enter the 15s trial window (keeping `last_good` + its gen_dir intact until stable).
    let (prev_procs, prev_good, prev_net, prev_gen_dir, dirs_to_discard, new_gen) = {
        let mut rt = runtime.lock().unwrap_or_else(|e| e.into_inner());
        rt.generation = rt.generation.wrapping_add(1);
        let new_gen = rt.generation;
        rt.log_file = prepared.log_file.clone();
        rt.run_dir = prepared.run_dir.clone();
        let was_running = rt.state.is_running_compat();
        rt.state = ServiceState::Starting;
        let procs: Vec<ManagedProc> = rt.procs.drain(..).collect();

        // If a previous unconfirmed Trial was running, inherit its confirmed `previous_good`
        // (i.e. `rt.last_good`) and schedule any unconfirmed gen_dirs for immediate cleanup.
        let prev_trial = rt.trial.take();
        let mut discard = Vec::new();
        if let Some(ref t) = prev_trial {
            discard.push(t.candidate.gen_dir.clone());
            if let Some(ref old_gd) = t.previous_gen_dir {
                discard.push(old_gd.clone());
            }
        }
        let prev = if was_running {
            rt.last_good
                .clone()
                .or_else(|| prev_trial.and_then(|t| t.previous_good))
        } else {
            None
        };
        let prev_net = rt
            .applied_net
            .take()
            .or_else(|| read_applied_net_marker(&state_dir))
            .or_else(|| read_applied_net_marker(&current_run_dir))
            .or_else(|| read_applied_net_marker(&prepared.run_dir));
        let old_active_gen = rt.active_gen_dir.take();
        if let Some(d) = old_active_gen {
            discard.push(d);
        }
        // Only preserve `prev_gen` when we actually have a confirmed `prev` runtime to roll back to
        let prev_gen = prev.as_ref().map(|p| p.gen_dir.clone());
        #[cfg(test)]
        if prev_net.as_ref().is_some_and(AppliedNetwork::has_any) {
            rt.teardown_invocations += 1;
        }
        (procs, prev, prev_net, prev_gen, discard, new_gen)
    };

    kill_all_procs(prev_procs);
    let mut residual_net: Option<AppliedNetwork> = None;
    if let Some(applied) = prev_net {
        if applied.has_any() {
            let td = execute_teardown(
                &applied,
                skip_net,
                #[cfg(test)]
                fail_td_test,
            );
            if td.is_clean() {
                clear_applied_net_marker(&state_dir);
                clear_applied_net_marker(&current_run_dir);
                clear_applied_net_marker(&prepared.run_dir);
            } else {
                write_applied_net_marker(&state_dir, &td.remaining);
                write_applied_net_marker(&prepared.run_dir, &td.remaining);
                residual_net = Some(td.remaining.clone());
                {
                    let mut rt = runtime.lock().unwrap_or_else(|e| e.into_inner());
                    rt.applied_net = Some(td.remaining);
                }
                append_log_file(
                    &prepared.log_file,
                    &format!("Warning: incomplete previous network cleanup: {}", td.errors.join(" | ")),
                );
            }
        } else {
            clear_applied_net_marker(&state_dir);
            clear_applied_net_marker(&current_run_dir);
            clear_applied_net_marker(&prepared.run_dir);
        }
    }
    for d in dirs_to_discard {
        if prev_gen_dir.as_ref() != Some(&d) && d != prepared.gen_dir {
            let _ = fs::remove_dir_all(d);
        }
    }

    if let Some(ref rem) = residual_net {
        if rem.has_any() && rem.route_table != prepared.route_table {
            let _ = fs::remove_dir_all(&prepared.gen_dir);
            let msg = format!(
                "Cannot switch to route table {}: previous route table {} still has uncleaned network rules; run Stop to retry cleanup.",
                prepared.route_table, rem.route_table
            );
            let mut rt = runtime.lock().unwrap_or_else(|e| e.into_inner());
            rt.state = ServiceState::Failed;
            rt.active_node = None;
            rt.active_core = None;
            rt.last_error = Some(msg.clone());
            append_log_file(&prepared.log_file, &msg);
            return Err(msg);
        }
    }

    if shutting_down.load(Ordering::SeqCst) {
        let _ = fs::remove_dir_all(&prepared.gen_dir);
        return Err("daemon is shutting down".into());
    }

    match activate_runtime(&prepared, skip_net, force_probe, shutting_down) {
        Ok((new_procs, applied_opt)) => {
            let merged_applied = match (residual_net, applied_opt) {
                (Some(mut rem), Some(new_net)) if rem.route_table == new_net.route_table => {
                    rem.nft_table_created |= new_net.nft_table_created;
                    rem.v4_rule_added |= new_net.v4_rule_added;
                    rem.v4_route_added |= new_net.v4_route_added;
                    rem.v6_rule_added |= new_net.v6_rule_added;
                    rem.v6_route_added |= new_net.v6_route_added;
                    Some(rem)
                }
                (rem @ Some(_), None) => rem,
                (_, new_net) => new_net,
            };

            if shutting_down.load(Ordering::SeqCst) {
                kill_all_procs(new_procs);
                if let Some(ref applied) = merged_applied {
                    let td = execute_teardown(
                        applied,
                        skip_net,
                        #[cfg(test)]
                        fail_td_test,
                    );
                    if td.is_clean() {
                        clear_applied_net_marker(&state_dir);
                        clear_applied_net_marker(&prepared.run_dir);
                    } else {
                        write_applied_net_marker(&state_dir, &td.remaining);
                        write_applied_net_marker(&prepared.run_dir, &td.remaining);
                        let mut rt = runtime.lock().unwrap_or_else(|e| e.into_inner());
                        rt.applied_net = Some(td.remaining);
                    }
                }
                let _ = fs::remove_dir_all(&prepared.gen_dir);
                return Err("daemon is shutting down".into());
            }

            if let Some(ref applied) = merged_applied {
                write_applied_net_marker(&state_dir, applied);
                write_applied_net_marker(&prepared.run_dir, applied);
            }
            let applied_opt = merged_applied;

            let elapsed = t0.elapsed().as_millis() as u64;
            let enter_trial = !using_fallback && !trial_window.is_zero();

            if enter_trial {
                // Keep confirmed `last_good` and `prev_gen_dir` intact until the 15s trial passes!
                {
                    let mut rt = runtime.lock().unwrap_or_else(|e| e.into_inner());
                    rt.procs = new_procs;
                    rt.state = ServiceState::Trial;
                    rt.active_node = Some(prepared.node_id.clone());
                    rt.active_core = Some(prepared.core_name.clone());
                    rt.active_route_table = prepared.route_table;
                    rt.using_fallback = false;
                    rt.reload_ms = Some(elapsed);
                    rt.last_error = None;
                    rt.active_gen_dir = Some(prepared.gen_dir.clone());
                    rt.applied_net = applied_opt;
                    rt.trial = Some(TrialState {
                        generation: new_gen,
                        started_at: Instant::now(),
                        candidate: prepared.clone(),
                        previous_good: prev_good,
                        previous_gen_dir: prev_gen_dir,
                    });
                }
                append_log_file(
                    &prepared.log_file,
                    &format!(
                        "Started passwall-rs ({} / {}, table {}) in {} ms; entering {}s trial window before committing last_good.",
                        prepared.core_name,
                        prepared.node_remarks,
                        prepared.route_table,
                        elapsed,
                        trial_window.as_secs()
                    ),
                );
            } else {
                // Fallback or zero-duration trial: commit immediately
                if !using_fallback {
                    if let Err(e) = store.save_last_good_snapshot_if_changed(&prepared.snapshot) {
                        append_log_file(
                            &prepared.log_file,
                            &format!("Warning: failed to persist last_good snapshot: {e}"),
                        );
                    }
                }
                {
                    let mut rt = runtime.lock().unwrap_or_else(|e| e.into_inner());
                    rt.procs = new_procs;
                    rt.state = ServiceState::Running;
                    rt.active_node = Some(prepared.node_id.clone());
                    rt.active_core = Some(prepared.core_name.clone());
                    rt.active_route_table = prepared.route_table;
                    rt.using_fallback = using_fallback;
                    rt.reload_ms = Some(elapsed);
                    rt.last_error = fallback_reason.clone();
                    rt.active_gen_dir = Some(prepared.gen_dir.clone());
                    rt.applied_net = applied_opt;
                    rt.last_good = Some(prepared.clone());
                    rt.trial = None;
                }
                if let Some(old_dir) = prev_gen_dir {
                    if old_dir != prepared.gen_dir {
                        let _ = fs::remove_dir_all(old_dir);
                    }
                }
                cleanup_stale_gen_dirs(&prepared.run_dir, Some(&prepared.gen_dir));
                if let Some(ref reason) = fallback_reason {
                    append_log_file(&prepared.log_file, reason);
                }
                append_log_file(
                    &prepared.log_file,
                    &format!(
                        "Started passwall-rs ({} / {}, table {}{}) in {} ms.",
                        prepared.core_name,
                        prepared.node_remarks,
                        prepared.route_table,
                        if using_fallback { ", fallback" } else { "" },
                        elapsed
                    ),
                );
            }
            Ok(())
        }
        Err((activate_err, failed_remaining)) => {
            if let Some(rem) = merge_same_table_net(residual_net.clone(), failed_remaining) {
                write_applied_net_marker(&state_dir, &rem);
                write_applied_net_marker(&prepared.run_dir, &rem);
                residual_net = Some(rem.clone());
                let mut rt = runtime.lock().unwrap_or_else(|e| e.into_inner());
                rt.applied_net = Some(rem);
            }
            let _ = fs::remove_dir_all(&prepared.gen_dir);
            append_log_file(
                &prepared.log_file,
                &format!("Activation failed: {activate_err}"),
            );

            if shutting_down.load(Ordering::SeqCst) {
                return Err(activate_err);
            }

            // 1. Live reload rollback using in-memory confirmed `prev_good`
            if let Some(prev) = prev_good {
                let incompatible_residual = residual_net
                    .as_ref()
                    .is_some_and(|r| r.has_any() && r.route_table != prev.route_table);
                if incompatible_residual {
                    if let Some(old_dir) = prev_gen_dir {
                        let _ = fs::remove_dir_all(old_dir);
                    }
                    let msg = format!(
                        "Reload failed ({activate_err}); skipped rollback because route table {} has uncleaned network rules.",
                        residual_net.as_ref().map(|r| r.route_table).unwrap_or(0)
                    );
                    let mut rt = runtime.lock().unwrap_or_else(|e| e.into_inner());
                    rt.state = ServiceState::Failed;
                    rt.active_node = None;
                    rt.active_core = None;
                    rt.using_fallback = false;
                    rt.last_error = Some(msg.clone());
                    rt.last_good = None;
                    rt.trial = None;
                    append_log_file(&prev_log_file, &msg);
                    return Err(msg);
                }

                append_log_file(
                    &prepared.log_file,
                    "Attempting automatic rollback to previous valid configuration...",
                );
                match activate_runtime(&prev, skip_net, force_probe, shutting_down) {
                    Ok((restored_procs, restored_net)) => {
                        let merged_net = merge_same_table_net(residual_net, restored_net);
                        if let Some(ref applied) = merged_net {
                            write_applied_net_marker(&state_dir, applied);
                            write_applied_net_marker(&prev.run_dir, applied);
                        }
                        if prev.run_dir != prepared.run_dir {
                            clear_applied_net_marker(&prepared.run_dir);
                        }
                        let msg = format!(
                            "Reload failed ({activate_err}); rolled back to previous node '{}'.",
                            prev.node_remarks
                        );
                        let prev_log = prev.log_file.clone();
                        let mut rt = runtime.lock().unwrap_or_else(|e| e.into_inner());
                        rt.procs = restored_procs;
                        rt.state = ServiceState::Running;
                        rt.active_node = Some(prev.node_id.clone());
                        rt.active_core = Some(prev.core_name.clone());
                        rt.active_route_table = prev.route_table;
                        rt.run_dir = prev.run_dir.clone();
                        rt.log_file = prev.log_file.clone();
                        rt.using_fallback = true;
                        rt.last_error = Some(msg.clone());
                        rt.active_gen_dir = Some(prev.gen_dir.clone());
                        rt.applied_net = merged_net;
                        rt.last_good = Some(prev);
                        rt.trial = None;
                        append_log_file(&prev_log, &msg);
                        return Err(msg);
                    }
                    Err((rb_err, rb_remaining)) => {
                        if let Some(rem) = merge_same_table_net(residual_net.clone(), rb_remaining) {
                            write_applied_net_marker(&state_dir, &rem);
                            write_applied_net_marker(&prev.run_dir, &rem);
                            let mut rt = runtime.lock().unwrap_or_else(|e| e.into_inner());
                            rt.run_dir = prev.run_dir.clone();
                            rt.applied_net = Some(rem);
                        }
                        if let Some(old_dir) = prev_gen_dir {
                            let _ = fs::remove_dir_all(old_dir);
                        }
                        let msg = format!(
                            "Reload failed ({activate_err}); rollback also failed ({rb_err})."
                        );
                        let mut rt = runtime.lock().unwrap_or_else(|e| e.into_inner());
                        rt.state = ServiceState::Failed;
                        rt.active_node = None;
                        rt.active_core = None;
                        rt.using_fallback = false;
                        rt.last_error = Some(msg.clone());
                        rt.last_good = None;
                        rt.trial = None;
                        append_log_file(&prev_log_file, &msg);
                        return Err(msg);
                    }
                }
            }

            // 2. Cold boot / reboot auto-start fallback using persisted `.snapshots/last_good`
            if allow_persisted_fallback && !using_fallback {
                if let Ok(Some(lg_snap)) = store.load_last_good_snapshot() {
                    if let Ok(lg_prepared) = prepare_candidate_from_snapshot(
                        &lg_snap,
                        skip_net,
                        force_probe,
                        shutting_down,
                    ) {
                        let incompatible_lg = residual_net
                            .as_ref()
                            .is_some_and(|r| r.has_any() && r.route_table != lg_prepared.route_table);
                        if incompatible_lg {
                            let _ = fs::remove_dir_all(&lg_prepared.gen_dir);
                        } else {
                            match activate_runtime(&lg_prepared, skip_net, force_probe, shutting_down) {
                                Ok((restored_procs, restored_net)) => {
                                    let merged_net = merge_same_table_net(residual_net, restored_net);
                                    if let Some(ref applied) = merged_net {
                                        write_applied_net_marker(&state_dir, applied);
                                        write_applied_net_marker(&lg_prepared.run_dir, applied);
                                    }
                                    if lg_prepared.run_dir != prepared.run_dir {
                                        clear_applied_net_marker(&prepared.run_dir);
                                    }
                                    let msg = format!(
                                        "Current config failed activation ({activate_err}); automatically restored last valid snapshot (node '{}').",
                                        lg_prepared.node_remarks
                                    );
                                    let mut rt = runtime.lock().unwrap_or_else(|e| e.into_inner());
                                    rt.procs = restored_procs;
                                    rt.state = ServiceState::Running;
                                    rt.active_node = Some(lg_prepared.node_id.clone());
                                    rt.active_core = Some(lg_prepared.core_name.clone());
                                    rt.active_route_table = lg_prepared.route_table;
                                    rt.run_dir = lg_prepared.run_dir.clone();
                                    rt.log_file = lg_prepared.log_file.clone();
                                    rt.using_fallback = true;
                                    rt.last_error = Some(msg.clone());
                                    rt.active_gen_dir = Some(lg_prepared.gen_dir.clone());
                                    rt.applied_net = merged_net;
                                    rt.last_good = Some(lg_prepared.clone());
                                    rt.trial = None;
                                    append_log_file(&lg_prepared.log_file, &msg);
                                    return Ok(());
                                }
                                Err((_, lg_rem)) => {
                                    if let Some(rem) = merge_same_table_net(residual_net.clone(), lg_rem) {
                                        write_applied_net_marker(&state_dir, &rem);
                                        write_applied_net_marker(&lg_prepared.run_dir, &rem);
                                        let mut rt = runtime.lock().unwrap_or_else(|e| e.into_inner());
                                        rt.run_dir = lg_prepared.run_dir.clone();
                                        rt.applied_net = Some(rem);
                                    }
                                    let _ = fs::remove_dir_all(&lg_prepared.gen_dir);
                                }
                            }
                        }
                    }
                }
            }

            if let Some(old_dir) = prev_gen_dir {
                let _ = fs::remove_dir_all(old_dir);
            }
            let mut rt = runtime.lock().unwrap_or_else(|e| e.into_inner());
            rt.state = ServiceState::Failed;
            rt.active_node = None;
            rt.active_core = None;
            rt.using_fallback = false;
            rt.last_error = Some(activate_err.clone());
            rt.trial = None;
            Err(activate_err)
        }
    }
}

fn record_preflight_error(runtime: &Arc<StdMutex<RuntimeState>>, err: &str) {
    let log_file = {
        let mut rt = runtime.lock().unwrap_or_else(|e| e.into_inner());
        rt.last_error = Some(err.to_string());
        rt.log_file.clone()
    };
    append_log_file(
        &log_file,
        &format!("Pre-flight validation failed (existing service untouched): {err}"),
    );
}

fn prepare_candidate_from_store(
    store: &Store,
    skip_net: bool,
    force_port_probe: bool,
    shutting_down: &Arc<AtomicBool>,
) -> Result<PreparedRuntime, String> {
    let snap = store
        .load_snapshot()
        .map_err(|e| format!("load config failed: {e}"))?;
    prepare_candidate_from_snapshot(&snap, skip_net, force_port_probe, shutting_down)
}

fn prepare_candidate_from_snapshot(
    snap: &StoreSnapshot,
    skip_net: bool,
    force_port_probe: bool,
    shutting_down: &Arc<AtomicBool>,
) -> Result<PreparedRuntime, String> {
    let log_file = PathBuf::from(&snap.config.logging.log_file);
    let route_table = snap.config.forwarding.validated_route_table()?;

    // 1. Conflict check BEFORE touching any running processes or routing tables.
    if !skip_net {
        let conflicts = detect_conflicts_for_table(route_table);
        if conflicts.has_conflict {
            return Err(conflicts.conflicts.join(" | "));
        }
    }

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
    fs::create_dir_all(&run_dir).map_err(|e| e.to_string())?;
    fs::create_dir_all(&cache_dir).map_err(|e| e.to_string())?;

    let adapter = adapter_for(node.core_type);
    let core_bin = adapter.binary_path(&snap.config.apps);
    if !core_bin.exists() {
        return Err(format!("Core binary not found: {}", core_bin.display()));
    }

    let desired_way = snap.config.forwarding.tcp_proxy_way;
    let use_ipt2socks_fallback =
        desired_way == TcpProxyWay::Redirect && !adapter.supports_redirect();
    let effective_tcp_way = desired_way;
    let mut notes = Vec::new();
    let ipt2socks_bin = if use_ipt2socks_fallback {
        notes.push(
            "Note: Tachyon native transparent proxy uses TProxy; Redirect mode will bridge via local SOCKS + ipt2socks."
                .into(),
        );
        let bin = find_bin("ipt2socks").ok_or_else(|| {
            "Redirect mode with Tachyon requires ipt2socks, or switch tcp_proxy_way to tproxy."
                .to_string()
        })?;
        Some(bin)
    } else {
        None
    };

    // Validate required DNS shunt binary upfront (Option A: no silent degradation)
    let chinadns_bin = PathBuf::from(&snap.config.apps.chinadns_ng_file);
    if snap.config.dns.shunt == DnsShunt::ChinadnsNg && !chinadns_bin.exists() {
        return Err(format!(
            "DNS shunt is configured as chinadns-ng, but binary not found at {}. Install chinadns-ng or switch DNS shunt to dnsmasq.",
            chinadns_bin.display()
        ));
    }

    let dnsmasq_bin = find_bin("dnsmasq");
    if snap.config.dns.shunt == DnsShunt::Dnsmasq && dnsmasq_bin.is_none() {
        return Err(
            "DNS shunt is configured as dnsmasq, but dnsmasq binary was not found on this system."
                .into(),
        );
    }

    let gen_id = GEN_SEQ.fetch_add(1, Ordering::Relaxed);
    let gen_dir = run_dir.join(format!("gen_{}_{gen_id}", std::process::id()));
    let dnsmasq_conf_dir = gen_dir.join("dnsmasq.d");
    fs::create_dir_all(&dnsmasq_conf_dir).map_err(|e| e.to_string())?;

    let build_res = (|| -> Result<PreparedRuntime, String> {
        let local_dns = detect_local_dns(&snap.config);
        let (direct_dns_host, direct_dns_port) = parse_dns_host_port(&local_dns, 53)
            .map_err(|e| format!("invalid direct DNS '{local_dns}': {e}"))?;
        let default_remote_port = if matches!(
            snap.config.dns.remote_protocol,
            RemoteDnsProtocol::Tls | RemoteDnsProtocol::Quic
        ) {
            853
        } else {
            53
        };
        let (remote_dns_host, remote_dns_port) =
            parse_dns_host_port(&snap.config.dns.remote_dns, default_remote_port)
                .map_err(|e| format!("invalid remote DNS '{}': {e}", snap.config.dns.remote_dns))?;

        let core_embedded_dns = matches!(
            (node.core_type, snap.config.dns.mode),
            (CoreType::Tachyon, DnsMode::Tachyon)
                | (CoreType::SingBox, DnsMode::SingBox)
                | (CoreType::Xray, DnsMode::Xray)
        ) || node.protocol == Protocol::Shunt;

        let dns_listen_port = snap.config.forwarding.dns_listen_port;
        let redir_port = snap.config.forwarding.redir_port;
        let use_fakedns = snap.config.dns.remote_fakedns
            || (node.protocol == Protocol::Shunt
                && node.shunt.as_ref().is_some_and(|s| s.fakedns));

        let core_req = CoreRunRequest {
            flag: "global".into(),
            node_id: Some(node.id.clone()),
            redir_port: if use_ipt2socks_fallback {
                None
            } else {
                Some(redir_port)
            },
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
            .generate_config(&core_req, snap)
            .map_err(|e| format!("generate core config failed: {e}"))?;

        if !generated.required_geosite_tags.is_empty()
            || !generated.required_geoip_tags.is_empty()
        {
            ensure_geo_srs(
                &snap.config.apps,
                &snap.config.rules,
                &srs_dir,
                &generated.required_geosite_tags,
                &generated.required_geoip_tags,
            )
            .map_err(|e| format!("geoview conversion failed: {e}"))?;
        }

        let core_cfg_path = gen_dir.join("global.json");
        fs::write(&core_cfg_path, &generated.config_text).map_err(|e| e.to_string())?;

        // Pre-validate primary core config with bounded timeout & shutdown awareness (issue 12)
        run_check_with_timeout(
            &core_bin,
            &adapter.check_args(&core_cfg_path),
            Duration::from_secs(CORE_CHECK_TIMEOUT_SECS),
            shutting_down,
            "Core config validation",
        )?;

        let mut specs: Vec<ProcSpec> = Vec::new();
        let core_log = if snap.config.logging.log_node {
            Some(run_dir.join("core.log"))
        } else {
            None
        };
        specs.push(ProcSpec {
            name: format!("core:{}", node.core_type.display_name()),
            bin: core_bin,
            args: adapter.run_args(&core_cfg_path),
            log_path: core_log,
            critical: true,
        });

        if let Some(ipt2socks) = ipt2socks_bin {
            specs.push(ProcSpec {
                name: "ipt2socks".into(),
                bin: ipt2socks,
                args: vec![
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
                log_path: None,
                critical: true,
            });
        }

        // Standalone DNS core when primary core did not embed DNS
        if !core_embedded_dns || use_ipt2socks_fallback {
            let dns_core = match snap.config.dns.mode {
                DnsMode::SingBox => CoreType::SingBox,
                DnsMode::Xray => CoreType::Xray,
                _ => CoreType::Tachyon,
            };
            let dns_adapter = adapter_for(dns_core);
            let dns_bin = dns_adapter.binary_path(&snap.config.apps);
            if !dns_bin.exists() {
                return Err(format!("DNS core binary not found: {}", dns_bin.display()));
            }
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
            let dns_gen = dns_adapter
                .generate_config(&dns_req, snap)
                .map_err(|e| format!("generate dns-core config failed: {e}"))?;
            let dns_cfg = gen_dir.join("dns.json");
            fs::write(&dns_cfg, &dns_gen.config_text).map_err(|e| e.to_string())?;
            run_check_with_timeout(
                &dns_bin,
                &dns_adapter.check_args(&dns_cfg),
                Duration::from_secs(CORE_CHECK_TIMEOUT_SECS),
                shutting_down,
                "DNS core config validation",
            )?;
            specs.push(ProcSpec {
                name: "dns-core".into(),
                bin: dns_bin,
                args: dns_adapter.run_args(&dns_cfg),
                log_path: None,
                critical: true,
            });
        }

        // DNS shunting: ChinaDNS-NG or Dnsmasq with native nftset rules.
        // Manual direct_host / proxy_host stay strictly separated from regional lists (issue 09).
        let rules_dir = PathBuf::from(&snap.config.rules.rules_dir);
        let domain_files =
            prepare_domain_rule_files(&snap.config, &rules_dir, &gen_dir, &dnsmasq_conf_dir);
        for conflict in &domain_files.conflicts {
            notes.push(format!("Warning: {conflict}"));
        }
        let dm_supports_nftset = dnsmasq_bin.as_deref().is_some_and(dnsmasq_supports_nftset);

        let mut dns_upstream_port = dns_listen_port;
        if snap.config.dns.shunt == DnsShunt::ChinadnsNg {
            let chinadns_port = snap.config.forwarding.chinadns_port;
            let conf = render_chinadns_config(
                &snap.config,
                chinadns_port,
                &local_dns,
                dns_listen_port,
                &rules_dir,
                domain_files.gfwlist_file.as_deref(),
                domain_files.chnlist_file.as_deref(),
            );
            let conf_path = gen_dir.join("chinadns_ng.conf");
            fs::write(&conf_path, conf).map_err(|e| e.to_string())?;
            let cdns_log = if snap.config.logging.log_chinadns_ng {
                Some(run_dir.join("chinadns_ng.log"))
            } else {
                None
            };
            specs.push(ProcSpec {
                name: "chinadns-ng".into(),
                bin: chinadns_bin,
                args: vec!["-C".into(), conf_path.display().to_string()],
                log_path: cdns_log,
                critical: true,
            });
            dns_upstream_port = chinadns_port;

            // Manual direct_host / proxy_host handled by frontend dnsmasq into dedicated sets.
            // Option A (issue 14): Refuse to silently drop manual domain egress constraints when
            // manual domain lists are active but dnsmasq lacks `nftset` support.
            if domain_files.direct_host_file.is_some() || domain_files.proxy_host_file.is_some() {
                if !skip_net && !dm_supports_nftset {
                    return Err(
                        "Manual direct_host/proxy_host rules are enabled, but dnsmasq is missing or lacks compiled `nftset` support. Install `dnsmasq-full` or disable manual direct/proxy host lists."
                            .into(),
                    );
                }
                let emit_nftset = dm_supports_nftset;
                let (dc, pc) = write_dnsmasq_manual_shunt_rules(
                    &snap.config,
                    &dnsmasq_conf_dir,
                    &local_dns,
                    dns_listen_port,
                    domain_files.direct_host_file.as_deref(),
                    domain_files.proxy_host_file.as_deref(),
                    emit_nftset,
                )
                .map_err(|e| format!("write manual dnsmasq shunt rules failed: {e}"))?;
                notes.push(format!(
                    "Manual domain shunt rules active: {dc} direct_host, {pc} proxy_host (nftset={emit_nftset})."
                ));
            }
        } else {
            // DnsShunt::Dnsmasq -> actively generate `server=` + `nftset=` domain shunting files
            let (dc, pc) = write_dnsmasq_manual_shunt_rules(
                &snap.config,
                &dnsmasq_conf_dir,
                &local_dns,
                dns_listen_port,
                domain_files.direct_host_file.as_deref(),
                domain_files.proxy_host_file.as_deref(),
                true,
            )
            .map_err(|e| format!("write manual dnsmasq shunt rules failed: {e}"))?;
            let (gfw_n, chn_n) = write_dnsmasq_shunt_rules(
                &snap.config,
                &dnsmasq_conf_dir,
                &local_dns,
                dns_listen_port,
                domain_files.gfwlist_file.as_deref(),
                domain_files.chnlist_file.as_deref(),
            )
            .map_err(|e| format!("write dnsmasq shunt rules failed: {e}"))?;
            notes.push(format!(
                "Dnsmasq DNS shunt active: generated {dc} direct, {pc} proxy, {gfw_n} gfw, {chn_n} chn nftset rules."
            ));
        }

        let mut dns_redirect_port = dns_upstream_port;
        let all_node_hosts: Vec<String> = snap
            .nodes
            .iter()
            .filter(|n| !n.address.is_empty())
            .map(|n| n.address.clone())
            .collect();
        write_vps_dns_bypass(&dnsmasq_conf_dir, &all_node_hosts, &local_dns);
        if let Some(dm_bin) = dnsmasq_bin {
            let dm_port = snap.config.forwarding.dnsmasq_port;
            let dm_conf_path = gen_dir.join("dnsmasq.conf");
            let dm_pid = gen_dir.join("dnsmasq.pid");
            let dm_conf = if snap.config.dns.shunt == DnsShunt::Dnsmasq {
                let default_up = if snap.config.dns.use_default_dns == "direct" {
                    local_dns.clone()
                } else {
                    format!("127.0.0.1#{dns_listen_port}")
                };
                render_dnsmasq_config_with_upstream(dm_port, &default_up, &dnsmasq_conf_dir, &dm_pid)
            } else {
                render_dnsmasq_config(dm_port, dns_upstream_port, &dnsmasq_conf_dir, &dm_pid)
            };
            fs::write(&dm_conf_path, dm_conf).map_err(|e| e.to_string())?;
            // Issue 10: Pre-validate candidate dnsmasq config (including nftset options) with real binary
            if !skip_net {
                validate_dnsmasq_config(&dm_bin, &dm_conf_path)?;
            }
            specs.push(ProcSpec {
                name: "dnsmasq".into(),
                bin: dm_bin,
                args: vec!["-k".into(), "-C".into(), dm_conf_path.display().to_string()],
                log_path: None,
                critical: true,
            });
            dns_redirect_port = dm_port;
        }

        // Enabled standalone Socks services (non-critical: failure degrades rather than breaks TProxy)
        if snap.config.socks_enabled {
            for s in snap.socks.iter().filter(|s| s.enabled) {
                let Some(sn) = snap.find_node(&s.node) else {
                    notes.push(format!(
                        "Warning: standalone socks `{}` references missing node `{}`",
                        s.id, s.node
                    ));
                    continue;
                };
                let s_adapter = adapter_for(sn.core_type);
                let s_bin = s_adapter.binary_path(&snap.config.apps);
                if !s_bin.exists() {
                    notes.push(format!(
                        "Warning: standalone socks `{}` binary missing: {}",
                        s.id,
                        s_bin.display()
                    ));
                    continue;
                }
                let s_req = CoreRunRequest {
                    flag: format!("socks_{}", s.id),
                    node_id: Some(sn.id.clone()),
                    local_socks_address: Some(if s.bind_local {
                        "127.0.0.1".into()
                    } else {
                        "0.0.0.0".into()
                    }),
                    local_socks_port: Some(s.port),
                    local_http_address: if s.http_port > 0 {
                        Some(if s.bind_local {
                            "127.0.0.1".into()
                        } else {
                            "0.0.0.0".into()
                        })
                    } else {
                        None
                    },
                    local_http_port: (s.http_port > 0).then_some(s.http_port),
                    direct_dns_udp: Some((direct_dns_host.clone(), direct_dns_port)),
                    ..Default::default()
                };
                match s_adapter.generate_config(&s_req, snap) {
                    Ok(sg) => {
                        let cfg_p = gen_dir.join(format!("socks_{}.json", s.id));
                        fs::write(&cfg_p, &sg.config_text).map_err(|e| e.to_string())?;
                        specs.push(ProcSpec {
                            name: format!("socks:{}", s.id),
                            bin: s_bin,
                            args: s_adapter.run_args(&cfg_p),
                            log_path: None,
                            critical: false,
                        });
                    }
                    Err(e) => {
                        notes.push(format!(
                            "Warning: failed to generate standalone socks `{}` config: {e}",
                            s.id
                        ));
                    }
                }
            }
        }

        // Render nftables script in the generation directory
        let vps_hosts = collect_vps_hosts(snap, &generated.direct_node_ids);
        let (mut vps_ipv4, mut vps_ipv6) = resolve_hosts_to_ips(&vps_hosts);
        if !direct_dns_host.is_empty() {
            if direct_dns_host.parse::<std::net::Ipv4Addr>().is_ok() {
                vps_ipv4.push(direct_dns_host);
            } else if direct_dns_host.parse::<std::net::Ipv6Addr>().is_ok() {
                vps_ipv6.push(direct_dns_host);
            }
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
        let direct_ipv6 = find_rule_file(&rules_dir, "direct_ip")
            .map(|p| load_ip_list_file(&p, true))
            .unwrap_or_default();
        let proxy_ipv4 = find_rule_file(&rules_dir, "proxy_ip")
            .map(|p| load_ip_list_file(&p, false))
            .unwrap_or_default();
        let proxy_ipv6 = find_rule_file(&rules_dir, "proxy_ip")
            .map(|p| load_ip_list_file(&p, true))
            .unwrap_or_default();
        let block_ipv4 = find_rule_file(&rules_dir, "block_ip")
            .map(|p| load_ip_list_file(&p, false))
            .unwrap_or_default();
        let block_ipv6 = find_rule_file(&rules_dir, "block_ip")
            .map(|p| load_ip_list_file(&p, true))
            .unwrap_or_default();

        let nft_input = NftRenderInput {
            config: snap.config.clone(),
            redir_port,
            dns_redirect_port,
            effective_tcp_way,
            vps_ipv4,
            vps_ipv6,
            wan_ipv4: detect_wan_ipv4(),
            wan_ipv6: detect_wan_ipv6(),
            chnroute_ipv4,
            chnroute_ipv6,
            direct_ipv4,
            direct_ipv6,
            proxy_ipv4,
            proxy_ipv6,
            block_ipv4,
            block_ipv6,
            acls: snap.acls.clone(),
            use_fakedns,
        };
        let nft_script = render_nft_script(&nft_input);
        let nft_path = gen_dir.join("passwall_rs.nft");
        fs::write(&nft_path, &nft_script).map_err(|e| e.to_string())?;

        let mut probe_tcp_ports = Vec::new();
        if (!skip_net || force_port_probe) && snap.config.node_socks_port > 0 {
            probe_tcp_ports.push(snap.config.node_socks_port);
        }

        Ok(PreparedRuntime {
            gen_dir: gen_dir.clone(),
            run_dir,
            nft_path,
            ipv6_tproxy: snap.config.forwarding.ipv6_tproxy,
            route_table,
            node_id: node.id,
            node_remarks: node.remarks,
            core_name: node.core_type.display_name().into(),
            log_file,
            specs,
            probe_tcp_ports,
            notes,
            snapshot: snap.clone(),
        })
    })();

    if build_res.is_err() {
        let _ = fs::remove_dir_all(&gen_dir);
    }
    build_res
}

fn wait_for_local_tcp_ports(
    ports: &[u16],
    spawned: &mut [ManagedProc],
    shutting_down: &Arc<AtomicBool>,
) -> Result<(), String> {
    if ports.is_empty() {
        return Ok(());
    }
    #[cfg(test)]
    let timeout_ms = TEST_PORT_PROBE_TIMEOUT_MS;
    #[cfg(not(test))]
    let timeout_ms = PORT_PROBE_TIMEOUT_MS;
    let deadline = Instant::now() + Duration::from_millis(timeout_ms);
    loop {
        if shutting_down.load(Ordering::SeqCst) {
            return Err("daemon is shutting down".into());
        }
        for proc in spawned.iter_mut() {
            if proc.critical {
                if let Ok(Some(status)) = proc.child.try_wait() {
                    return Err(format!(
                        "critical process {} exited before local ports became ready ({status})",
                        proc.name
                    ));
                }
            }
        }
        let mut all_ready = true;
        let mut not_ready_port = 0u16;
        for &port in ports {
            let addr: SocketAddr = ([127, 0, 0, 1], port).into();
            if TcpStream::connect_timeout(&addr, Duration::from_millis(80)).is_err() {
                all_ready = false;
                not_ready_port = port;
                break;
            }
        }
        if all_ready {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(format!(
                "critical process stayed alive, but required local TCP port 127.0.0.1:{not_ready_port} did not become ready within {} ms",
                timeout_ms
            ));
        }
        std::thread::sleep(Duration::from_millis(40));
    }
}

fn activate_runtime(
    prepared: &PreparedRuntime,
    skip_net: bool,
    force_port_probe: bool,
    shutting_down: &Arc<AtomicBool>,
) -> Result<(Vec<ManagedProc>, Option<AppliedNetwork>), (String, Option<AppliedNetwork>)> {
    if shutting_down.load(Ordering::SeqCst) {
        return Err(("daemon is shutting down".into(), None));
    }
    let mut spawned: Vec<ManagedProc> = Vec::with_capacity(prepared.specs.len());
    let now = Instant::now();

    for spec in &prepared.specs {
        if shutting_down.load(Ordering::SeqCst) {
            kill_all_procs(spawned);
            return Err(("daemon is shutting down".into(), None));
        }
        match spawn_process(&spec.bin, &spec.args, spec.log_path.as_deref()) {
            Ok(child) => {
                spawned.push(ManagedProc {
                    name: spec.name.clone(),
                    bin: spec.bin.clone(),
                    args: spec.args.clone(),
                    log_path: spec.log_path.clone(),
                    critical: spec.critical,
                    child,
                    restarts: 0,
                    started_at: now,
                    next_retry_at: None,
                    dead: false,
                    exhausted: false,
                    last_exit: None,
                });
            }
            Err(e) => {
                if spec.critical {
                    kill_all_procs(spawned);
                    return Err((
                        format!(
                            "failed to spawn {} ({}): {e}",
                            spec.name,
                            spec.bin.display()
                        ),
                        None,
                    ));
                }
                append_log_file(
                    &prepared.log_file,
                    &format!(
                        "Warning: non-critical process {} failed to spawn: {e}",
                        spec.name
                    ),
                );
            }
        }
    }

    // Brief startup health check to catch immediate bind/config crashes before switching firewall rules
    std::thread::sleep(Duration::from_millis(HEALTH_CHECK_DELAY_MS));
    if shutting_down.load(Ordering::SeqCst) {
        kill_all_procs(spawned);
        return Err(("daemon is shutting down".into(), None));
    }
    for proc in &mut spawned {
        if proc.critical {
            if let Ok(Some(status)) = proc.child.try_wait() {
                let name = proc.name.clone();
                kill_all_procs(spawned);
                return Err((
                    format!("critical process {name} exited immediately after start ({status})"),
                    None,
                ));
            }
        }
    }

    // Probe required local listening ports before switching nftables/policy routing
    if !skip_net || force_port_probe {
        if let Err(e) = wait_for_local_tcp_ports(&prepared.probe_tcp_ports, &mut spawned, shutting_down) {
            kill_all_procs(spawned);
            return Err((e, None));
        }
    }

    if shutting_down.load(Ordering::SeqCst) {
        kill_all_procs(spawned);
        return Err(("daemon is shutting down".into(), None));
    }

    let applied_opt = if !skip_net {
        match apply_nft(&prepared.nft_path, prepared.ipv6_tproxy, prepared.route_table) {
            Ok(applied) => Some(applied),
            Err(pw_net::NetError::ApplyRollbackIncomplete {
                cause,
                remaining,
                teardown_errors,
            }) => {
                kill_all_procs(spawned);
                return Err((
                    format!(
                        "apply nftables/policy routes failed ({cause}); incomplete rollback (retry Stop): {}",
                        teardown_errors.join(" | ")
                    ),
                    Some(remaining),
                ));
            }
            Err(e) => {
                kill_all_procs(spawned);
                return Err((format!("apply nftables/policy routes failed: {e}"), None));
            }
        }
    } else {
        None
    };

    Ok((spawned, applied_opt))
}

fn run_check_with_timeout(
    bin: &Path,
    args: &[String],
    timeout: Duration,
    shutting_down: &Arc<AtomicBool>,
    label: &str,
) -> Result<(), String> {
    use std::io::Read as _;
    let mut child = Command::new(bin)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("failed to run {label}: {e}"))?;

    // Drain stderr continuously in a bounded helper thread so large output cannot deadlock
    // the pipe AND a descendant holding stderr open after child exit cannot bypass `deadline`.
    let stderr_buf: Arc<StdMutex<Vec<u8>>> = Arc::new(StdMutex::new(Vec::new()));
    let stderr_done = Arc::new(AtomicBool::new(false));
    if let Some(mut se) = child.stderr.take() {
        let buf_ref = stderr_buf.clone();
        let done_ref = stderr_done.clone();
        std::thread::spawn(move || {
            let mut chunk = [0u8; 4096];
            loop {
                match se.read(&mut chunk) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        let mut b = buf_ref.lock().unwrap_or_else(|e| e.into_inner());
                        if b.len() < 64 * 1024 {
                            let take = (64 * 1024 - b.len()).min(n);
                            b.extend_from_slice(&chunk[..take]);
                        }
                    }
                }
            }
            done_ref.store(true, Ordering::SeqCst);
        });
    } else {
        stderr_done.store(true, Ordering::SeqCst);
    }

    let deadline = Instant::now() + timeout;
    loop {
        if shutting_down.load(Ordering::SeqCst) {
            let _ = child.kill();
            let _ = child.wait();
            return Err("daemon is shutting down".into());
        }
        match child.try_wait() {
            Ok(Some(status)) => {
                // Wait briefly (bounded by overall deadline and <= 100ms) for stderr reader to finish
                let drain_until = deadline.min(Instant::now() + Duration::from_millis(100));
                while !stderr_done.load(Ordering::SeqCst) && Instant::now() < drain_until {
                    std::thread::sleep(Duration::from_millis(10));
                }
                if !status.success() {
                    let err_txt = {
                        let b = stderr_buf.lock().unwrap_or_else(|e| e.into_inner());
                        String::from_utf8_lossy(&b).trim().to_string()
                    };
                    return Err(format!("{label} failed: {err_txt}"));
                }
                return Ok(());
            }
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!(
                        "{label} timed out after {}s",
                        timeout.as_secs()
                    ));
                }
                std::thread::sleep(Duration::from_millis(40));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("{label} wait error: {e}"));
            }
        }
    }
}

fn kill_all_procs(procs: Vec<ManagedProc>) {
    for mut proc in procs {
        let _ = proc.child.kill();
        let _ = proc.child.wait();
    }
}

fn append_log_file(log_file: &Path, msg: &str) {
    if let Some(p) = log_file.parent() {
        let _ = fs::create_dir_all(p);
    }
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(log_file) {
        let _ = writeln!(f, "[{ts}] {msg}");
    }
}

fn spawn_process(bin: &Path, args: &[String], log_path: Option<&Path>) -> std::io::Result<Child> {
    let mut cmd = Command::new(bin);
    cmd.args(args).stdin(Stdio::null());
    if let Some(lp) = log_path {
        if let Some(p) = lp.parent() {
            let _ = fs::create_dir_all(p);
        }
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

fn detect_wan_ipv6() -> Vec<String> {
    let Ok(out) = Command::new("ip")
        .args(["-6", "-o", "addr", "show", "scope", "global"])
        .output()
    else {
        return Vec::new();
    };
    let mut ips = Vec::new();
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if let Some(idx) = parts.iter().position(|p| *p == "inet6") {
            if let Some(cidr) = parts.get(idx + 1) {
                if let Some(ip_str) = cidr.split('/').next() {
                    if let Ok(ip) = ip_str.parse::<std::net::Ipv6Addr>() {
                        if !ip.is_loopback() && !ips.iter().any(|x| x == ip_str) {
                            ips.push(ip.to_string());
                        }
                    }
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
