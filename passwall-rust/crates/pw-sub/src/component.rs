use crate::SubError;
use pw_model::{AppConfig, TachyonVariant};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::Read;
use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};
use std::sync::{Mutex, OnceLock};
use std::time::UNIX_EPOCH;

type VerCacheEntry = (u64, u64, String);
static VERSION_CACHE: OnceLock<Mutex<HashMap<String, VerCacheEntry>>> = OnceLock::new();
static ARCH_CACHE: OnceLock<String> = OnceLock::new();
static ACTIVE_UPDATES: OnceLock<Mutex<HashSet<String>>> = OnceLock::new();
static UPDATE_SEQ: AtomicU64 = AtomicU64::new(1);

struct ComponentUpdateGuard {
    key: String,
}

impl ComponentUpdateGuard {
    fn acquire(component: &str) -> Result<Self, SubError> {
        let set = ACTIVE_UPDATES.get_or_init(|| Mutex::new(HashSet::new()));
        let mut guard = set.lock().unwrap_or_else(|e| e.into_inner());
        if !guard.insert(component.to_string()) {
            return Err(SubError::Invalid(format!(
                "component `{component}` update is already in progress"
            )));
        }
        Ok(Self {
            key: component.to_string(),
        })
    }
}

impl Drop for ComponentUpdateGuard {
    fn drop(&mut self) {
        if let Some(set) = ACTIVE_UPDATES.get() {
            if let Ok(mut guard) = set.lock() {
                guard.remove(&self.key);
            }
        }
    }
}

/// Compute lowercase hex SHA-256 of a file using a fixed 64 KiB streaming buffer
/// so large archives never spike heap memory on low-RAM routers.
pub fn sha256_file_streaming(path: &Path) -> Result<String, SubError> {
    let mut f = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher.finalize().iter().map(|b| format!("{b:02x}")).collect())
}

fn available_bytes_at(dir: &Path) -> Option<u64> {
    let out = Command::new("df")
        .args(["-kP", &dir.display().to_string()])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let data_line = text.lines().rev().find(|l| !l.trim().is_empty() && !l.starts_with("Filesystem"))?;
    let cols: Vec<&str> = data_line.split_whitespace().collect();
    // POSIX `df -kP`: Filesystem 1024-blocks Used Available Capacity Mounted-on
    let avail_kb = if cols.len() >= 6 {
        cols[3].parse::<u64>().ok()?
    } else if cols.len() >= 4 {
        cols[cols.len() - 3].parse::<u64>().ok()?
    } else {
        return None;
    };
    avail_kb.checked_mul(1024)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ComponentStatus {
    pub name: String,
    pub path: String,
    pub installed: bool,
    pub version: String,
    pub arch: String,
    pub supports_perf: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ComponentCheckResult {
    pub component: String,
    pub local_version: String,
    pub remote_version: String,
    pub has_update: bool,
    pub asset_name: String,
    pub download_url: String,
    pub size: u64,
    pub digest: Option<String>,
    pub html_url: String,
}

pub fn detect_arch() -> String {
    ARCH_CACHE
        .get_or_init(|| {
            let machine = Command::new("uname")
                .arg("-m")
                .output()
                .ok()
                .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
                .unwrap_or_default();
            if machine.starts_with("armv7") {
                return "armv7".into();
            }
            if machine.starts_with("armv6") {
                return "armv6".into();
            }
            if machine.starts_with('i') && machine.ends_with("86") {
                return "x86".into();
            }
            if machine == "mips" {
                if let Ok(rel) = fs::read_to_string("/etc/openwrt_release") {
                    if rel.contains("mipsel") {
                        return "mipsel".into();
                    }
                }
            }
            machine
        })
        .clone()
}

pub fn tachyon_supports_perf(arch: &str) -> bool {
    matches!(arch, "aarch64" | "rockchip" | "armv8" | "x86_64")
}

/// Semver comparison supporting prerelease tags (`0.7.7-beta.7 < 0.7.7`) and OpenWrt `-rN` revisions.
pub fn compare_semver(a: &str, b: &str) -> Ordering {
    fn split_pre(v: &str) -> (&str, Option<&str>) {
        let v = v.trim().trim_start_matches('v');
        if let Some((core, pre)) = v.split_once('-') {
            let is_openwrt_rev = (pre.starts_with('r') || pre.starts_with('R'))
                && pre[1..].chars().all(|c| c.is_ascii_digit())
                && pre.len() > 1;
            if pre.chars().next().is_some_and(|c| c.is_ascii_alphabetic()) && !is_openwrt_rev {
                return (core, Some(pre));
            }
        }
        (v, None)
    }

    let (core_a, pre_a) = split_pre(a);
    let (core_b, pre_b) = split_pre(b);

    let nums = |s: &str| -> Vec<u64> {
        s.split(['.', '-'])
            .map(|p| {
                p.trim_start_matches(['r', 'R'])
                    .parse::<u64>()
                    .unwrap_or(0)
            })
            .collect()
    };
    let na = nums(core_a);
    let nb = nums(core_b);
    let max_len = na.len().max(nb.len());
    for i in 0..max_len {
        let va = *na.get(i).unwrap_or(&0);
        let vb = *nb.get(i).unwrap_or(&0);
        match va.cmp(&vb) {
            Ordering::Equal => {}
            ord => return ord,
        }
    }

    match (pre_a, pre_b) {
        (None, None) => Ordering::Equal,
        (Some(_), None) => Ordering::Less,
        (None, Some(_)) => Ordering::Greater,
        (Some(pa), Some(pb)) => {
            let sa: Vec<&str> = pa.split(['.', '-']).collect();
            let sb: Vec<&str> = pb.split(['.', '-']).collect();
            let pmax = sa.len().max(sb.len());
            for i in 0..pmax {
                match (sa.get(i), sb.get(i)) {
                    (None, Some(_)) => return Ordering::Less,
                    (Some(_), None) => return Ordering::Greater,
                    (Some(x), Some(y)) => {
                        let ord = match (x.parse::<u64>(), y.parse::<u64>()) {
                            (Ok(nx), Ok(ny)) => nx.cmp(&ny),
                            _ => x.cmp(y),
                        };
                        if ord != Ordering::Equal {
                            return ord;
                        }
                    }
                    (None, None) => break,
                }
            }
            Ordering::Equal
        }
    }
}

pub fn get_local_version(component: &str, path: &str) -> String {
    let p = Path::new(path);
    let Ok(meta) = fs::metadata(p) else {
        return String::new();
    };
    let mtime = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let cache_key = (meta.len(), mtime);
    let cache = VERSION_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Ok(guard) = cache.lock() {
        if let Some((saved_len, saved_mtime, saved_ver)) = guard.get(path) {
            if (*saved_len, *saved_mtime) == cache_key {
                return saved_ver.clone();
            }
        }
    }

    let args: &[&str] = match component {
        "tachyon" | "sing-box" | "xray" => &["version"],
        "geoview" => &["-version"],
        "chinadns-ng" => &["-V"],
        _ => &["--version"],
    };
    let Ok(out) = Command::new(path).args(args).output() else {
        return String::new();
    };
    let text = String::from_utf8_lossy(&out.stdout);
    let first = text.lines().next().unwrap_or("").trim();
    let ver = match component {
        "tachyon" | "xray" | "geoview" | "chinadns-ng" => {
            first.split_whitespace().nth(1).unwrap_or("").to_string()
        }
        "sing-box" => first.split_whitespace().nth(2).unwrap_or("").to_string(),
        _ => first.to_string(),
    };
    if let Ok(mut guard) = cache.lock() {
        guard.insert(path.to_string(), (cache_key.0, cache_key.1, ver.clone()));
    }
    ver
}

pub fn list_components(apps: &AppConfig) -> Vec<ComponentStatus> {
    let arch = detect_arch();
    let perf = tachyon_supports_perf(&arch);
    let defs = [
        ("tachyon", apps.tachyon_file.clone()),
        ("sing-box", apps.sing_box_file.clone()),
        ("xray", apps.xray_file.clone()),
        ("geoview", apps.geoview_file.clone()),
        ("chinadns-ng", apps.chinadns_ng_file.clone()),
    ];
    // Run version probes in parallel so page load latency is bounded by the slowest single binary (~0.3s) instead of sum (~1s).
    let mut handles = Vec::with_capacity(defs.len());
    for (name, path) in defs {
        let arch_c = arch.clone();
        handles.push(std::thread::spawn(move || {
            let ver = get_local_version(name, &path);
            ComponentStatus {
                name: name.into(),
                path,
                installed: !ver.is_empty(),
                version: ver,
                arch: arch_c,
                supports_perf: if name == "tachyon" { perf } else { false },
            }
        }));
    }
    handles
        .into_iter()
        .filter_map(|h| h.join().ok())
        .collect()
}

pub fn check_component_update(
    component: &str,
    apps: &AppConfig,
) -> Result<ComponentCheckResult, SubError> {
    check_component_update_with_proxy(component, apps, None)
}

pub fn check_component_update_with_proxy(
    component: &str,
    apps: &AppConfig,
    socks_proxy: Option<&str>,
) -> Result<ComponentCheckResult, SubError> {
    let arch = detect_arch();
    let (repo, prerelease, bin_path) = match component {
        "tachyon" => ("Dushnilin/tachyon-core", apps.tachyon_prerelease, apps.tachyon_file.as_str()),
        "sing-box" => ("SagerNet/sing-box", false, apps.sing_box_file.as_str()),
        "xray" => ("XTLS/Xray-core", true, apps.xray_file.as_str()),
        "geoview" => ("snowie2000/geoview", false, apps.geoview_file.as_str()),
        "chinadns-ng" => ("zfl9/chinadns-ng", false, apps.chinadns_ng_file.as_str()),
        other => return Err(SubError::Invalid(format!("unknown component: {other}"))),
    };

    let api_url = if prerelease {
        format!("https://api.github.com/repos/{repo}/releases?per_page=1")
    } else {
        format!("https://api.github.com/repos/{repo}/releases/latest")
    };
    let body = curl_get_with_opts(&api_url, &apps.gh_proxy_url, socks_proxy, Some(4 * 1024 * 1024))?;
    let parsed: serde_json::Value = serde_json::from_str(&body)?;
    let release = if parsed.is_array() {
        parsed.get(0).cloned().unwrap_or(serde_json::Value::Null)
    } else {
        parsed
    };
    let tag = release
        .get("tag_name")
        .and_then(|v| v.as_str())
        .ok_or_else(|| SubError::Invalid("missing tag_name in release JSON".into()))?
        .to_string();
    let html_url = release
        .get("html_url")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let assets = release
        .get("assets")
        .and_then(|v| v.as_array())
        .ok_or_else(|| SubError::Invalid("missing assets in release JSON".into()))?;

    let asset = match component {
        "tachyon" => {
            let mapped_arch = match arch.as_str() {
                "aarch64" | "rockchip" | "armv8" => "aarch64",
                "x86_64" => "x86_64",
                "x86" => "i386_pentium4",
                "armv7" => "armv7",
                "armv6" => "armv6",
                "mips" => "mips",
                "mipsel" => "mipsel",
                "riscv64" => "riscv64",
                other => other,
            };
            let variant = if apps.tachyon_variant == TachyonVariant::Perf && !tachyon_supports_perf(&arch) {
                TachyonVariant::Standard
            } else {
                apps.tachyon_variant
            };
            let target_for = |v: TachyonVariant| match v {
                TachyonVariant::Light => format!("tachyon-core-{mapped_arch}-{tag}_light.tar.gz"),
                TachyonVariant::Perf => format!("tachyon-core-{mapped_arch}-{tag}-perf.tar.gz"),
                TachyonVariant::Standard => format!("tachyon-core-{mapped_arch}-{tag}.tar.gz"),
            };
            let primary = target_for(variant);
            let fallback = target_for(TachyonVariant::Standard);
            assets
                .iter()
                .find(|a| a.get("name").and_then(|n| n.as_str()) == Some(primary.as_str()))
                .or_else(|| {
                    assets
                        .iter()
                        .find(|a| a.get("name").and_then(|n| n.as_str()) == Some(fallback.as_str()))
                })
                .ok_or_else(|| SubError::Invalid(format!("no tachyon asset for {mapped_arch}")))?
        }
        "sing-box" => {
            let needle = match arch.as_str() {
                "aarch64" | "rockchip" | "armv8" => "linux-arm64-musl",
                "x86_64" => "linux-amd64-musl",
                "armv7" => "linux-armv7-musl",
                _ => "linux-arm64-musl",
            };
            assets
                .iter()
                .find(|a| {
                    a.get("name")
                        .and_then(|n| n.as_str())
                        .is_some_and(|n| n.contains(needle) && n.ends_with(".tar.gz"))
                })
                .ok_or_else(|| SubError::Invalid(format!("no sing-box asset for {arch}")))?
        }
        "chinadns-ng" => {
            let spec = match arch.as_str() {
                "aarch64" | "rockchip" | "armv8" => "aarch64-linux-musl@generic+v8a",
                "x86_64" => "x86_64-linux-musl@x86_64@",
                "x86" => "i386-linux-musl@i686",
                "armv7" => "arm-linux-musleabihf@generic+v7a",
                "armv6" => "arm-linux-musleabi@generic+v6+",
                "mips" => "mips-linux-musl@mips32@",
                "mipsel" => "mipsel-linux-musl@mips32@",
                "riscv64" => "riscv64-linux-musl@baseline_rv64",
                _ => "aarch64-linux-musl@generic+v8a",
            };
            assets
                .iter()
                .find(|a| {
                    a.get("name")
                        .and_then(|n| n.as_str())
                        .is_some_and(|n| n.starts_with("chinadns-ng+wolfssl@") && n.contains(spec))
                })
                .or_else(|| {
                    assets.iter().find(|a| {
                        a.get("name")
                            .and_then(|n| n.as_str())
                            .is_some_and(|n| n.starts_with("chinadns-ng@") && n.contains(spec))
                    })
                })
                .ok_or_else(|| SubError::Invalid(format!("no chinadns-ng asset for {arch}")))?
        }
        "xray" => {
            let needle = match arch.as_str() {
                "aarch64" | "rockchip" | "armv8" => "Xray-linux-arm64-v8a.zip",
                "x86_64" => "Xray-linux-64.zip",
                "x86" => "Xray-linux-32.zip",
                "armv7" => "Xray-linux-arm32-v7a.zip",
                "armv6" => "Xray-linux-arm32-v6.zip",
                "mips" => "Xray-linux-mips32.zip",
                "mipsel" => "Xray-linux-mips32le.zip",
                "riscv64" => "Xray-linux-riscv64.zip",
                _ => "Xray-linux-arm64-v8a.zip",
            };
            assets
                .iter()
                .find(|a| a.get("name").and_then(|n| n.as_str()) == Some(needle))
                .ok_or_else(|| SubError::Invalid(format!("no xray asset for {arch}")))?
        }
        "geoview" => {
            let needle = match arch.as_str() {
                "aarch64" | "rockchip" | "armv8" => "geoview-linux-arm64",
                "x86_64" => "geoview-linux-amd64",
                "x86" => "geoview-linux-i386",
                "armv7" => "geoview-linux-armv7",
                "armv6" => "geoview-linux-armv6",
                "mips" => "geoview-linux-mips",
                "mipsel" => "geoview-linux-mipsle",
                "riscv64" => "geoview-linux-riscv64",
                _ => "geoview-linux-arm64",
            };
            assets
                .iter()
                .find(|a| a.get("name").and_then(|n| n.as_str()) == Some(needle))
                .ok_or_else(|| SubError::Invalid(format!("no geoview asset for {arch}")))?
        }
        _ => {
            let needle = match arch.as_str() {
                "aarch64" | "rockchip" | "armv8" => "arm64",
                "x86_64" => "64",
                _ => &arch,
            };
            assets
                .iter()
                .find(|a| {
                    a.get("name")
                        .and_then(|n| n.as_str())
                        .is_some_and(|n| n.contains("linux") && n.contains(needle))
                })
                .ok_or_else(|| SubError::Invalid(format!("no {component} asset for {arch}")))?
        }
    };

    let asset_name = asset.get("name").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let download_url = asset
        .get("browser_download_url")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let size = asset.get("size").and_then(|v| v.as_u64()).unwrap_or(0);
    let mut digest = asset.get("digest").and_then(|v| v.as_str()).map(str::to_string);

    if digest.is_none() {
        let dg_name = format!("{asset_name}.dgst");
        let sha_name = format!("{asset_name}.sha256");
        let sums_url = assets
            .iter()
            .find(|a| {
                a.get("name").and_then(|n| n.as_str()).is_some_and(|n| {
                    n == "SHA256SUMS"
                        || n == "sha256sums.txt"
                        || n == dg_name
                        || n == sha_name
                })
            })
            .and_then(|a| a.get("browser_download_url").and_then(|u| u.as_str()));
        if let Some(sums_url) = sums_url {
            if let Ok(sums_txt) =
                curl_get_with_opts(sums_url, &apps.gh_proxy_url, socks_proxy, Some(256 * 1024))
            {
                for line in sums_txt.lines() {
                    let trimmed = line.trim();
                    // Xray `.dgst` format: `SHA2-256= <64-hex>`
                    if let Some(rest) = trimmed.strip_prefix("SHA2-256=").or_else(|| trimmed.strip_prefix("SHA256=")) {
                        let hash = rest.trim();
                        if hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit()) {
                            digest = Some(format!("sha256:{}", hash.to_ascii_lowercase()));
                            break;
                        }
                    }
                    let mut parts = trimmed.split_whitespace();
                    if let (Some(hash), Some(fname)) = (parts.next(), parts.next()) {
                        let clean = fname.trim_start_matches('*').trim_start_matches("./");
                        if clean == asset_name
                            && hash.len() == 64
                            && hash.bytes().all(|b| b.is_ascii_hexdigit())
                        {
                            digest = Some(format!("sha256:{}", hash.to_ascii_lowercase()));
                            break;
                        }
                    } else if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
                        digest = Some(format!("sha256:{}", trimmed.to_ascii_lowercase()));
                        break;
                    }
                }
            }
        }
    }

    let local_version = get_local_version(component, bin_path);
    let has_update = local_version.is_empty()
        || compare_semver(&local_version, &tag) == Ordering::Less;

    Ok(ComponentCheckResult {
        component: component.into(),
        local_version,
        remote_version: tag,
        has_update,
        asset_name,
        download_url,
        size,
        digest,
        html_url,
    })
}

/// Download, streaming SHA256-verify in pure Rust, extract, and atomically install a component binary.
pub fn update_component(component: &str, apps: &AppConfig) -> Result<ComponentCheckResult, SubError> {
    update_component_with_proxy(component, apps, None, false)
}

/// Update a component with optional local SOCKS5 proxy acceleration and explicit unverified override.
/// By default (Option A), refuses to install when upstream release omits a verifiable SHA256 digest.
pub fn update_component_with_proxy(
    component: &str,
    apps: &AppConfig,
    socks_proxy: Option<&str>,
    allow_unverified_override: bool,
) -> Result<ComponentCheckResult, SubError> {
    let _in_flight = ComponentUpdateGuard::acquire(component)?;
    let chk = check_component_update_with_proxy(component, apps, socks_proxy)?;
    let allow_unverified = allow_unverified_override || apps.allow_unverified_component_update;
    if chk.digest.is_none() && !allow_unverified {
        return Err(SubError::Invalid(format!(
            "release {} for `{component}` ({}) provides no verifiable SHA256 digest; refusing unverified binary installation (enable explicit override if you trust this source)",
            chk.remote_version, chk.asset_name
        )));
    }
    let target_path = match component {
        "tachyon" => &apps.tachyon_file,
        "sing-box" => &apps.sing_box_file,
        "xray" => &apps.xray_file,
        "geoview" => &apps.geoview_file,
        "chinadns-ng" => &apps.chinadns_ng_file,
        _ => return Err(SubError::Invalid(format!("unknown component: {component}"))),
    };

    let tmp_root = std::env::temp_dir();
    if chk.size > 0 {
        let required_tmp = chk.size.saturating_mul(3).saturating_add(4 * 1024 * 1024);
        if let Some(avail) = available_bytes_at(&tmp_root) {
            if avail < required_tmp {
                return Err(SubError::Invalid(format!(
                    "insufficient temporary space in {}: need ~{} MiB, available {} MiB",
                    tmp_root.display(),
                    required_tmp / (1024 * 1024),
                    avail / (1024 * 1024),
                )));
            }
        }
    }

    let seq = UPDATE_SEQ.fetch_add(1, AtomicOrdering::Relaxed);
    let tmp_dir = tmp_root.join(format!(
        "pw_rs_update_{}_{}_{seq}",
        component,
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&tmp_dir);
    fs::create_dir_all(&tmp_dir)?;

    let result = (|| -> Result<ComponentCheckResult, SubError> {
        let archive_path = tmp_dir.join(&chk.asset_name);

        curl_download_with_opts(
            &chk.download_url,
            &archive_path,
            &apps.gh_proxy_url,
            socks_proxy,
            180,
            Some(128 * 1024 * 1024),
        )?;

        if let Some(ref digest) = chk.digest {
            let expected = digest
                .strip_prefix("sha256:")
                .ok_or_else(|| SubError::Invalid("unsupported digest format".into()))?;
            let actual = sha256_file_streaming(&archive_path)?;
            if !actual.eq_ignore_ascii_case(expected) {
                return Err(SubError::Invalid(format!(
                    "SHA256 mismatch: expected {expected}, got {actual}"
                )));
            }
        }

        let extracted_bin = if chk.asset_name.ends_with(".tar.gz") {
            let ex_dir = tmp_dir.join("extracted");
            fs::create_dir_all(&ex_dir)?;
            let out = Command::new("tar")
                .args(["-xzf", &archive_path.display().to_string(), "-C", &ex_dir.display().to_string()])
                .output()?;
            if !out.status.success() {
                return Err(SubError::Invalid(format!(
                    "tar extract failed: {}",
                    String::from_utf8_lossy(&out.stderr)
                )));
            }
            // Free archive immediately after extraction to reduce tmpfs peak usage
            let _ = fs::remove_file(&archive_path);
            find_extracted_binary(&ex_dir, component)
                .ok_or_else(|| SubError::Invalid("extracted binary not found in archive".into()))?
        } else if chk.asset_name.ends_with(".zip") {
            let ex_dir = tmp_dir.join("extracted");
            fs::create_dir_all(&ex_dir)?;
            let out = Command::new("unzip")
                .args(["-o", &archive_path.display().to_string(), "-d", &ex_dir.display().to_string()])
                .output()?;
            if !out.status.success() {
                return Err(SubError::Invalid("unzip failed".into()));
            }
            let _ = fs::remove_file(&archive_path);
            find_extracted_binary(&ex_dir, component)
                .ok_or_else(|| SubError::Invalid("extracted binary not found in zip".into()))?
        } else {
            archive_path.clone()
        };

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&extracted_bin, fs::Permissions::from_mode(0o755));
        }

        // Smoke-verify binary runs on this device before replacing
        let new_ver = get_local_version(component, &extracted_bin.display().to_string());
        if new_ver.is_empty() {
            return Err(SubError::Invalid(
                "downloaded binary failed version check on this device".into(),
            ));
        }

        if let Some(parent) = Path::new(target_path).parent() {
            fs::create_dir_all(parent)?;
            if let Ok(meta) = fs::metadata(&extracted_bin) {
                if let Some(avail) = available_bytes_at(parent) {
                    let needed = meta.len().saturating_add(512 * 1024);
                    if avail < needed {
                        return Err(SubError::Invalid(format!(
                            "insufficient space in {}: need ~{} KiB, available {} KiB",
                            parent.display(),
                            needed / 1024,
                            avail / 1024
                        )));
                    }
                }
            }
        }
        let tmp_dest = format!("{target_path}.new.{}.{seq}", std::process::id());
        if let Err(e) = fs::copy(&extracted_bin, &tmp_dest) {
            let _ = fs::remove_file(&tmp_dest);
            return Err(e.into());
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&tmp_dest, fs::Permissions::from_mode(0o755));
        }
        if let Err(e) = fs::rename(&tmp_dest, target_path) {
            let _ = fs::remove_file(&tmp_dest);
            return Err(e.into());
        }
        Ok(chk)
    })();

    let _ = fs::remove_dir_all(&tmp_dir);
    result
}

fn find_extracted_binary(dir: &Path, component: &str) -> Option<std::path::PathBuf> {
    let prefix = match component {
        "tachyon" => "tachyon-core",
        "sing-box" => "sing-box",
        "xray" => "xray",
        other => other,
    };
    for entry in fs::read_dir(dir).ok()?.flatten() {
        let p = entry.path();
        if p.is_file() {
            if let Some(name) = p.file_name().and_then(|n| n.to_str()) {
                if name == prefix || name.starts_with(prefix) {
                    return Some(p);
                }
            }
        } else if p.is_dir() {
            if let Some(found) = find_extracted_binary(&p, component) {
                return Some(found);
            }
        }
    }
    None
}

pub const MAX_SUBSCRIPTION_BYTES: usize = 8 * 1024 * 1024;

pub fn curl_get(url: &str, gh_proxy: &str) -> Result<String, SubError> {
    curl_get_with_opts(url, gh_proxy, None, Some(MAX_SUBSCRIPTION_BYTES))
}

/// Fetch a URL via `curl` with strict TLS verification (NO `-k`), bounded response size
/// (preventing OOM on small routers), and optional local SOCKS5 proxy routing.
pub fn curl_get_with_opts(
    url: &str,
    gh_proxy: &str,
    socks_proxy: Option<&str>,
    max_bytes: Option<usize>,
) -> Result<String, SubError> {
    let limit = max_bytes.unwrap_or(MAX_SUBSCRIPTION_BYTES);
    let run = |target: &str, proxy: Option<&str>| -> Result<String, SubError> {
        let mut cmd = Command::new("curl");
        cmd.args([
            "-fsSL",
            "--connect-timeout",
            "8",
            "--max-time",
            "20",
        ]);
        if let Some(p) = proxy.filter(|s| !s.trim().is_empty()) {
            cmd.args(["--proxy", p]);
        }
        cmd.arg(target)
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());

        let mut child = cmd.spawn()?;
        let mut stdout = child.stdout.take().expect("piped stdout");
        let mut buf: Vec<u8> = Vec::new();
        let mut chunk = [0u8; 16 * 1024];
        loop {
            let n = stdout.read(&mut chunk)?;
            if n == 0 {
                break;
            }
            if buf.len().saturating_add(n) > limit {
                let _ = child.kill();
                let _ = child.wait();
                return Err(SubError::Invalid(format!(
                    "response from {target} exceeded size limit ({} bytes)",
                    limit
                )));
            }
            buf.extend_from_slice(&chunk[..n]);
        }
        let mut stderr_buf = String::new();
        if let Some(mut se) = child.stderr.take() {
            let _ = se.read_to_string(&mut stderr_buf);
        }
        let status = child.wait()?;
        if !status.success() {
            let stderr = stderr_buf.trim();
            return Err(SubError::Curl(format!("{stderr} ({target})")));
        }
        Ok(String::from_utf8_lossy(&buf).into_owned())
    };

    // When local proxy is enabled, hit the original upstream directly through the proxy first,
    // then fall back to direct / gh_proxy if the proxy node fails or rejects domestic endpoints.
    if let Some(proxy) = socks_proxy.filter(|s| !s.trim().is_empty()) {
        match run(url, Some(proxy)) {
            Ok(body) => return Ok(body),
            Err(proxy_err) => {
                if url.starts_with("https://api.github.com/") {
                    if let Ok(body) = run(url, None) {
                        return Ok(body);
                    }
                    let proxied = apply_gh_proxy(url, gh_proxy);
                    if proxied != url {
                        if let Ok(body) = run(&proxied, None) {
                            return Ok(body);
                        }
                    }
                } else {
                    let fallback_url = apply_gh_proxy(url, gh_proxy);
                    if let Ok(body) = run(&fallback_url, None) {
                        return Ok(body);
                    }
                }
                return Err(proxy_err);
            }
        }
    }

    // GitHub API often rejects generic download proxies; prefer direct for api.github.com with proxy fallback.
    if url.starts_with("https://api.github.com/") {
        match run(url, None) {
            Ok(body) => return Ok(body),
            Err(direct_err) => {
                let proxied = apply_gh_proxy(url, gh_proxy);
                if proxied != url {
                    if let Ok(body) = run(&proxied, None) {
                        return Ok(body);
                    }
                }
                return Err(direct_err);
            }
        }
    }
    let final_url = apply_gh_proxy(url, gh_proxy);
    run(&final_url, None)
}

pub fn curl_download(url: &str, dest: &Path, gh_proxy: &str) -> Result<(), SubError> {
    curl_download_with_opts(url, dest, gh_proxy, None, 180, None)
}

pub fn curl_download_with_timeout(
    url: &str,
    dest: &Path,
    gh_proxy: &str,
    max_secs: u32,
) -> Result<(), SubError> {
    curl_download_with_opts(url, dest, gh_proxy, None, max_secs, None)
}

/// Download a file to `dest` with strict TLS verification (NO `-k`), optional local SOCKS5 proxy,
/// and optional max filesize cap.
pub fn curl_download_with_opts(
    url: &str,
    dest: &Path,
    gh_proxy: &str,
    socks_proxy: Option<&str>,
    max_secs: u32,
    max_bytes: Option<u64>,
) -> Result<(), SubError> {
    let run_dl = |target: &str, proxy: Option<&str>| -> Result<(), SubError> {
        let max_s = max_secs.to_string();
        let mut cmd = Command::new("curl");
        cmd.args([
            "-fsSL",
            "--connect-timeout",
            "8",
            "--speed-limit",
            "1024",
            "--speed-time",
            "12",
            "--max-time",
            &max_s,
        ]);
        if let Some(limit) = max_bytes {
            cmd.args(["--max-filesize", &limit.to_string()]);
        }
        if let Some(p) = proxy.filter(|s| !s.trim().is_empty()) {
            cmd.args(["--proxy", p]);
        }
        let out = cmd
            .args(["-o", &dest.display().to_string(), target])
            .output()?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
            return Err(SubError::Curl(format!("{stderr} ({target})")));
        }
        Ok(())
    };

    if let Some(proxy) = socks_proxy.filter(|s| !s.trim().is_empty()) {
        match run_dl(url, Some(proxy)) {
            Ok(()) => return Ok(()),
            Err(proxy_err) => {
                let fallback_url = apply_gh_proxy(url, gh_proxy);
                let _ = fs::remove_file(dest);
                if run_dl(&fallback_url, None).is_ok() {
                    return Ok(());
                }
                return Err(proxy_err);
            }
        }
    }

    let final_url = apply_gh_proxy(url, gh_proxy);
    run_dl(&final_url, None)
}

fn apply_gh_proxy(url: &str, gh_proxy: &str) -> String {
    let p = gh_proxy.trim();
    if p.is_empty() || !url.contains("github") {
        return url.to_string();
    }
    if p.ends_with('/') {
        format!("{p}{url}")
    } else {
        format!("{p}/{url}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn concurrent_component_update_guard_rejects_overlap_and_releases_on_drop() {
        let g1 = ComponentUpdateGuard::acquire("test-comp").expect("first acquire");
        assert!(
            ComponentUpdateGuard::acquire("test-comp").is_err(),
            "duplicate concurrent update for same component must fail"
        );
        // Different component can still proceed concurrently
        let g2 = ComponentUpdateGuard::acquire("other-comp").expect("other component acquire");
        drop(g1);
        drop(g2);
        // After drop, acquiring again succeeds
        let _g3 = ComponentUpdateGuard::acquire("test-comp").expect("re-acquire after drop");
    }

    #[test]
    fn available_bytes_query_succeeds_for_temp_dir() {
        let avail = available_bytes_at(&std::env::temp_dir());
        assert!(avail.is_some_and(|b| b > 0));
    }
}
