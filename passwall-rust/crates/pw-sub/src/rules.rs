use crate::SubError;
use crate::component::curl_download_with_opts;
use pw_model::{AppConfig, RulesConfig, parse_strict_cidr};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};

static ACTIVE_RULE_UPDATES: OnceLock<Mutex<HashSet<String>>> = OnceLock::new();
static RULE_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

struct RuleUpdateGuard {
    target: String,
}

impl RuleUpdateGuard {
    fn acquire(target: &str) -> Result<Self, SubError> {
        let set = ACTIVE_RULE_UPDATES.get_or_init(|| Mutex::new(HashSet::new()));
        let mut guard = set.lock().unwrap_or_else(|e| e.into_inner());
        if !guard.insert(target.to_string()) {
            return Err(SubError::Invalid(format!(
                "rule `{target}` update is already in progress"
            )));
        }
        Ok(Self {
            target: target.to_string(),
        })
    }
}

impl Drop for RuleUpdateGuard {
    fn drop(&mut self) {
        if let Some(set) = ACTIVE_RULE_UPDATES.get() {
            if let Ok(mut guard) = set.lock() {
                guard.remove(&self.target);
            }
        }
    }
}

fn sha256_file_hex(path: &Path) -> Result<String, SubError> {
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
    let digest = hasher.finalize();
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
    }
    Ok(out)
}

fn file_sig(path: &Path) -> String {
    match fs::metadata(path) {
        Ok(m) => {
            let mtime = m
                .modified()
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| d.as_secs())
                .unwrap_or(0);
            format!("{}:{mtime}", m.len())
        }
        Err(_) => "unknown".into(),
    }
}

/// Ensure required `geosite-*` and `geoip-*` `.srs` files exist and stay fresh when
/// upstream `.dat` files or `geoview` change. Converts into a temp file first and
/// atomically swaps only on success so existing valid `.srs` caches remain intact on failure.
pub fn ensure_geo_srs(
    apps: &AppConfig,
    rules: &RulesConfig,
    srs_dir: &Path,
    geosite_tags: &[String],
    geoip_tags: &[String],
) -> Result<(), SubError> {
    if geosite_tags.is_empty() && geoip_tags.is_empty() {
        return Ok(());
    }
    if !Path::new(&apps.geoview_file).exists() {
        return Err(SubError::Invalid(format!(
            "geoview not found at {}",
            apps.geoview_file
        )));
    }
    fs::create_dir_all(srs_dir)?;
    let asset_dir = Path::new(&rules.v2ray_location_asset);
    let geosite_dat = asset_dir.join("geosite.dat");
    let geoip_dat = asset_dir.join("geoip.dat");
    let gv_sig = file_sig(Path::new(&apps.geoview_file));

    if !geosite_tags.is_empty() {
        if geosite_dat.exists() {
            let dat_hash = sha256_file_hex(&geosite_dat)?;
            for tag in geosite_tags {
                let expected_meta = format!("v1|geosite|{tag}|{dat_hash}|{gv_sig}");
                let out_srs = srs_dir.join(format!("geosite-{tag}.srs"));
                let meta_path = srs_dir.join(format!("geosite-{tag}.srs.meta"));
                if is_srs_cache_fresh(&out_srs, &meta_path, &expected_meta) {
                    continue;
                }
                convert_one_atomic(
                    &apps.geoview_file,
                    "geosite",
                    &geosite_dat,
                    tag,
                    &out_srs,
                    &meta_path,
                    &expected_meta,
                )?;
            }
        } else {
            for tag in geosite_tags {
                let out_srs = srs_dir.join(format!("geosite-{tag}.srs"));
                if !fs::metadata(&out_srs).is_ok_and(|m| m.len() > 0) {
                    return Err(SubError::Invalid(format!(
                        "geosite.dat not found at {} and cached {} is missing",
                        geosite_dat.display(),
                        out_srs.display()
                    )));
                }
            }
        }
    }
    if !geoip_tags.is_empty() {
        if geoip_dat.exists() {
            let dat_hash = sha256_file_hex(&geoip_dat)?;
            for tag in geoip_tags {
                let expected_meta = format!("v1|geoip|{tag}|{dat_hash}|{gv_sig}");
                let out_srs = srs_dir.join(format!("geoip-{tag}.srs"));
                let meta_path = srs_dir.join(format!("geoip-{tag}.srs.meta"));
                if is_srs_cache_fresh(&out_srs, &meta_path, &expected_meta) {
                    continue;
                }
                convert_one_atomic(
                    &apps.geoview_file,
                    "geoip",
                    &geoip_dat,
                    tag,
                    &out_srs,
                    &meta_path,
                    &expected_meta,
                )?;
            }
        } else {
            for tag in geoip_tags {
                let out_srs = srs_dir.join(format!("geoip-{tag}.srs"));
                if !fs::metadata(&out_srs).is_ok_and(|m| m.len() > 0) {
                    return Err(SubError::Invalid(format!(
                        "geoip.dat not found at {} and cached {} is missing",
                        geoip_dat.display(),
                        out_srs.display()
                    )));
                }
            }
        }
    }
    Ok(())
}

fn is_srs_cache_fresh(srs_path: &Path, meta_path: &Path, expected_meta: &str) -> bool {
    let Ok(m) = fs::metadata(srs_path) else {
        return false;
    };
    if m.len() == 0 {
        return false;
    }
    match fs::read_to_string(meta_path) {
        Ok(stored) => stored.trim() == expected_meta,
        Err(_) => false,
    }
}

fn convert_one_atomic(
    geoview_bin: &str,
    geo_type: &str,
    input: &Path,
    tag: &str,
    output: &Path,
    meta_path: &Path,
    meta_content: &str,
) -> Result<(), SubError> {
    let seq = RULE_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let fname = output
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("geo.srs");
    let tmp = output.with_file_name(format!(".{fname}.tmp.{}.{seq}", std::process::id()));
    let _ = fs::remove_file(&tmp);

    let out = Command::new(geoview_bin)
        .args([
            "-type",
            geo_type,
            "-action",
            "convert",
            "-input",
            &input.display().to_string(),
            "-list",
            tag,
            "-output",
            &tmp.display().to_string(),
            "-lowmem=true",
        ])
        .output();

    let out = match out {
        Ok(o) => o,
        Err(e) => {
            let _ = fs::remove_file(&tmp);
            return Err(SubError::Io(e));
        }
    };
    if !out.status.success() {
        let _ = fs::remove_file(&tmp);
        return Err(SubError::Invalid(format!(
            "geoview convert {geo_type}:{tag} failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    let tmp_len = fs::metadata(&tmp).map(|m| m.len()).unwrap_or(0);
    if tmp_len == 0 {
        let _ = fs::remove_file(&tmp);
        return Err(SubError::Invalid(format!(
            "geoview convert {geo_type}:{tag} produced empty output"
        )));
    }
    if let Ok(f) = File::open(&tmp) {
        let _ = f.sync_all();
    }
    if let Err(e) = fs::rename(&tmp, output) {
        let _ = fs::remove_file(&tmp);
        return Err(SubError::Io(e));
    }
    pw_model::store::write_atomic(meta_path, meta_content.as_bytes())
        .map_err(|e| SubError::Invalid(format!("failed to write SRS cache metadata: {e}")))?;
    Ok(())
}

fn read_protobuf_varint(data: &[u8], pos: &mut usize) -> Option<u64> {
    let mut result = 0u64;
    let mut shift = 0u32;
    while *pos < data.len() && shift < 64 {
        let b = data[*pos];
        *pos += 1;
        result |= ((b & 0x7f) as u64) << shift;
        if (b & 0x80) == 0 {
            return Some(result);
        }
        shift += 7;
    }
    None
}

fn read_protobuf_varint_reader<R: Read>(r: &mut R, bytes_read: &mut u64) -> Result<Option<u64>, SubError> {
    let mut result = 0u64;
    let mut shift = 0u32;
    let mut b = [0u8; 1];
    loop {
        let n = r.read(&mut b)?;
        if n == 0 {
            if shift == 0 {
                return Ok(None);
            }
            return Err(SubError::Invalid("truncated protobuf varint at EOF".into()));
        }
        *bytes_read += 1;
        if shift >= 64 {
            return Err(SubError::Invalid("protobuf varint overflow (>10 bytes)".into()));
        }
        let byte = b[0];
        if shift == 63 && byte > 1 {
            return Err(SubError::Invalid("protobuf varint exceeds u64 range".into()));
        }
        result |= ((byte & 0x7f) as u64) << shift;
        if (byte & 0x80) == 0 {
            return Ok(Some(result));
        }
        shift += 7;
    }
}

/// Streaming O(1)-memory full-file protobuf wire framing validator for V2Ray `geoip.dat` / `geosite.dat`.
/// Walks EVERY top-level `repeated Entry entry = 1` record via `Seek` from byte 0 to exact EOF
/// using only a 160-byte stack buffer (zero heap allocation, milliseconds on 15+ MiB files),
/// catching both garbage prefixes and corrupted/appended trailing bytes.
fn validate_v2ray_geo_dat_wire(target: &str, path: &Path) -> Result<(), SubError> {
    let mut f = File::open(path)?;
    let total_len = f.metadata()?.len();
    let mut offset = 0u64;
    let mut valid_entries = 0usize;
    let mut head = [0u8; 160];

    while offset < total_len {
        let Some(tag) = read_protobuf_varint_reader(&mut f, &mut offset)? else {
            break;
        };
        // Top-level field 1, wire type 2 (length-delimited) => (1 << 3) | 2 == 0x0a
        if tag != 0x0a {
            return Err(SubError::Invalid(format!(
                "downloaded `{target}` is not a valid V2Ray GeoIP/GeoSite protobuf (unexpected tag 0x{tag:x} at offset {offset})"
            )));
        }
        let Some(msg_len) = read_protobuf_varint_reader(&mut f, &mut offset)? else {
            return Err(SubError::Invalid(format!(
                "downloaded `{target}` has truncated protobuf length at offset {offset}"
            )));
        };
        let Some(entry_end) = offset.checked_add(msg_len) else {
            return Err(SubError::Invalid(format!(
                "downloaded `{target}` protobuf record length overflow"
            )));
        };
        if msg_len == 0 || entry_end > total_len {
            return Err(SubError::Invalid(format!(
                "downloaded `{target}` has out-of-bounds protobuf record length ({msg_len}) at offset {offset}"
            )));
        }

        // Validate entry's leading field header using stack buffer (O(1) memory, 32-bit safe)
        let peek_len = msg_len.min(head.len() as u64) as usize;
        f.read_exact(&mut head[..peek_len])?;
        let mut inner = 0usize;
        let inner_tag = read_protobuf_varint(&head[..peek_len], &mut inner);
        match inner_tag {
            Some(0x0a) => {
                // Field 1: country_code string (wire type 2)
                let Some(cl_u64) = read_protobuf_varint(&head[..peek_len], &mut inner) else {
                    return Err(SubError::Invalid(format!(
                        "downloaded `{target}` has truncated country_code length at entry #{valid_entries}"
                    )));
                };
                if cl_u64 == 0
                    || cl_u64 > 128
                    || (inner as u64).checked_add(cl_u64).is_none_or(|end| end > msg_len)
                {
                    return Err(SubError::Invalid(format!(
                        "downloaded `{target}` has invalid country/site code length ({cl_u64}) at entry #{valid_entries}"
                    )));
                }
                let cl = cl_u64 as usize;
                if inner + cl <= peek_len {
                    let code_bytes = &head[inner..inner + cl];
                    if !code_bytes.iter().all(|&b| {
                        b.is_ascii_alphanumeric()
                            || matches!(b, b'-' | b'_' | b'!' | b'@' | b'.')
                    }) {
                        return Err(SubError::Invalid(format!(
                            "downloaded `{target}` contains invalid country/site code bytes at entry #{valid_entries}"
                        )));
                    }
                }
            }
            Some(0x12) | Some(0x22) => {
                // Length-delimited field 2 (cidr/domain) or field 4 (code)
                let Some(fl_u64) = read_protobuf_varint(&head[..peek_len], &mut inner) else {
                    return Err(SubError::Invalid(format!(
                        "downloaded `{target}` has truncated nested field length at entry #{valid_entries}"
                    )));
                };
                if (inner as u64).checked_add(fl_u64).is_none_or(|end| end > msg_len) {
                    return Err(SubError::Invalid(format!(
                        "downloaded `{target}` nested field length ({fl_u64}) exceeds entry bounds at entry #{valid_entries}"
                    )));
                }
            }
            Some(0x18) => {
                // Wire-type-0 bool field 3 (`reverse_match` / `inverse_match`)
                let Some(val) = read_protobuf_varint(&head[..peek_len], &mut inner) else {
                    return Err(SubError::Invalid(format!(
                        "downloaded `{target}` has truncated bool varint at entry #{valid_entries}"
                    )));
                };
                if val > 1 || (inner as u64) > msg_len {
                    return Err(SubError::Invalid(format!(
                        "downloaded `{target}` has invalid bool field value ({val}) at entry #{valid_entries}"
                    )));
                }
            }
            _ => {
                return Err(SubError::Invalid(format!(
                    "downloaded `{target}` entry #{valid_entries} header is not a valid GeoIP/GeoSite record"
                )));
            }
        }

        valid_entries += 1;
        offset = entry_end;
        if offset < total_len {
            f.seek(SeekFrom::Start(offset))?;
        }
    }

    if valid_entries == 0 || offset != total_len {
        return Err(SubError::Invalid(format!(
            "downloaded `{target}` protobuf framing incomplete ({valid_entries} entries, offset {offset}/{total_len})"
        )));
    }
    Ok(())
}

fn verify_geo_dat_with_geoview(
    geoview_bin: &str,
    target: &str,
    path: &Path,
) -> Result<(), SubError> {
    if geoview_bin.is_empty() || !Path::new(geoview_bin).exists() {
        return Ok(());
    }
    let probe_val = match target {
        "geoip" => "223.5.5.5",
        "geosite" => "google.com",
        _ => return Ok(()),
    };
    let out = Command::new(geoview_bin)
        .args([
            "-type",
            target,
            "-action",
            "lookup",
            "-input",
            &path.display().to_string(),
            "-value",
            probe_val,
            "-lowmem=true",
        ])
        .output()?;
    if !out.status.success() {
        return Err(SubError::Invalid(format!(
            "geoview rejected downloaded `{target}`: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    if stdout.lines().filter(|l| !l.trim().is_empty()).count() == 0 {
        return Err(SubError::Invalid(format!(
            "geoview lookup for `{probe_val}` returned empty result on downloaded `{target}`"
        )));
    }
    Ok(())
}

/// Validate a freshly downloaded rule file before replacing the live rule file.
/// For IP route lists (`chnroute`, `chnroute6`), rejects ANY invalid CIDR (with line number)
/// using the exact same strict parser as the nftables loader.
pub fn validate_downloaded_rule(target: &str, path: &Path) -> Result<usize, SubError> {
    validate_and_normalize_rule(target, path).map(|(count, _)| count)
}

/// Validate and return `(valid_count, normalized_text_for_text_lists)`.
/// Binary targets (`geoip`, `geosite`) return `(file_bytes, None)`.
pub fn validate_and_normalize_rule(
    target: &str,
    path: &Path,
) -> Result<(usize, Option<String>), SubError> {
    let meta = fs::metadata(path)?;
    if meta.len() == 0 {
        return Err(SubError::Invalid(format!(
            "downloaded `{target}` file is empty"
        )));
    }

    let mut head_buf = [0u8; 4096];
    let head_len = {
        let mut f = File::open(path)?;
        f.read(&mut head_buf)?
    };
    let head_slice = &head_buf[..head_len];
    let head_lower = String::from_utf8_lossy(head_slice).to_ascii_lowercase();
    let looks_like_html_or_json_err = head_lower.contains("<html")
        || head_lower.contains("<!doctype")
        || head_lower.contains("<head>")
        || head_lower.contains("<title>")
        || head_lower.trim_start().starts_with("{\"message\"")
        || head_lower.trim_start().starts_with("{\"error\"");

    if looks_like_html_or_json_err {
        return Err(SubError::Invalid(format!(
            "downloaded `{target}` looks like an HTML/API error page, refusing to replace live rule"
        )));
    }

    match target {
        "geoip" | "geosite" => {
            if meta.len() < 16 * 1024 {
                return Err(SubError::Invalid(format!(
                    "downloaded `{target}` binary is unexpectedly small ({} bytes)",
                    meta.len()
                )));
            }
            validate_v2ray_geo_dat_wire(target, path)?;
            Ok((meta.len() as usize, None))
        }
        "chnroute" | "chnroute6" => {
            if head_slice.contains(&0) {
                return Err(SubError::Invalid(format!(
                    "downloaded `{target}` contains binary NUL bytes"
                )));
            }
            let ipv6 = target == "chnroute6";
            let f = File::open(path)?;
            let reader = BufReader::new(f);
            let mut seen: HashSet<String> = HashSet::new();
            let mut normalized: Vec<String> = Vec::new();

            for (idx, line) in reader.lines().enumerate() {
                let line_no = idx + 1;
                let line = line?;
                let trimmed = line.trim();
                if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with("//") {
                    continue;
                }
                let Some(norm) = parse_strict_cidr(trimmed, ipv6) else {
                    return Err(SubError::Invalid(format!(
                        "downloaded `{target}` has invalid {} CIDR at line {line_no}: '{trimmed}'",
                        if ipv6 { "IPv6" } else { "IPv4" }
                    )));
                };
                if seen.insert(norm.clone()) {
                    normalized.push(norm);
                }
            }

            let min_entries = if ipv6 { 10 } else { 50 };
            if normalized.len() < min_entries {
                return Err(SubError::Invalid(format!(
                    "downloaded `{target}` has too few valid entries ({}, need >= {min_entries})",
                    normalized.len()
                )));
            }
            let count = normalized.len();
            let mut text = normalized.join("\n");
            text.push('\n');
            Ok((count, Some(text)))
        }
        "gfwlist" | "chnlist" => {
            if head_slice.contains(&0) {
                return Err(SubError::Invalid(format!(
                    "downloaded `{target}` contains binary NUL bytes"
                )));
            }
            let f = File::open(path)?;
            let reader = BufReader::new(f);
            let mut seen: HashSet<String> = HashSet::new();
            let mut normalized: Vec<String> = Vec::new();
            let mut invalid = 0usize;

            for line in reader.lines() {
                let line = line?;
                let trimmed = line.trim();
                if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with("//") {
                    continue;
                }
                if is_valid_domain_rule_line(trimmed) {
                    if seen.insert(trimmed.to_ascii_lowercase()) {
                        normalized.push(trimmed.to_string());
                    }
                } else {
                    invalid += 1;
                }
            }

            let valid = normalized.len();
            let total = valid + invalid;
            if valid < 20 {
                return Err(SubError::Invalid(format!(
                    "downloaded `{target}` has too few valid entries ({valid} valid, {invalid} invalid, need >= 20)"
                )));
            }
            if total > 0 && invalid * 100 / total >= 10 {
                return Err(SubError::Invalid(format!(
                    "downloaded `{target}` has excessive invalid lines ({invalid}/{total}), refusing to replace live rule"
                )));
            }
            let mut text = normalized.join("\n");
            text.push('\n');
            Ok((valid, Some(text)))
        }
        other => Err(SubError::Invalid(format!("unknown rule target: {other}"))),
    }
}

fn is_valid_domain_rule_line(s: &str) -> bool {
    let mut d = s;
    if let Some(rest) = d.strip_prefix("domain:") {
        d = rest;
    } else if let Some(rest) = d.strip_prefix("full:") {
        d = rest;
    }
    let d = d.trim_start_matches('.').trim_end_matches('.');
    if d.len() < 3 || !d.contains('.') {
        return false;
    }
    if d.parse::<Ipv4Addr>().is_ok() || d.parse::<Ipv6Addr>().is_ok() {
        return false;
    }
    d.bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.' || b == b'_')
}

/// Update one rule list (`gfwlist`, `chnroute`, `chnroute6`, `chnlist`, `geoip`, `geosite`).
/// Uses per-target concurrency lock, unique temp file, strict validation + normalization,
/// and fallback URLs.
pub fn update_rule(target: &str, rules: &RulesConfig, gh_proxy: &str) -> Result<String, SubError> {
    update_rule_with_opts(target, rules, gh_proxy, None, None)
}

/// Update one rule list with optional local SOCKS5 proxy routing and `geoview` consumer validation.
/// Backs up existing `.dat` files (`*.dat.bak`) before replacing them so operators can always recover.
pub fn update_rule_with_opts(
    target: &str,
    rules: &RulesConfig,
    gh_proxy: &str,
    socks_proxy: Option<&str>,
    geoview_bin: Option<&str>,
) -> Result<String, SubError> {
    let _in_flight = RuleUpdateGuard::acquire(target)?;
    let rules_dir = Path::new(&rules.rules_dir);
    let asset_dir = Path::new(&rules.v2ray_location_asset);
    fs::create_dir_all(rules_dir)?;
    fs::create_dir_all(asset_dir)?;

    let (urls, dest) = match target {
        "gfwlist" => (rules.gfwlist_url.clone(), rules_dir.join("gfwlist")),
        "chnroute" => (rules.chnroute_url.clone(), rules_dir.join("chnroute")),
        "chnroute6" => (rules.chnroute6_url.clone(), rules_dir.join("chnroute6")),
        "chnlist" => (rules.chnlist_url.clone(), rules_dir.join("chnlist")),
        "geoip" => (vec![rules.geoip_url.clone()], asset_dir.join("geoip.dat")),
        "geosite" => (vec![rules.geosite_url.clone()], asset_dir.join("geosite.dat")),
        other => return Err(SubError::Invalid(format!("unknown rule target: {other}"))),
    };

    let mut errors: Vec<String> = Vec::new();
    let seq = RULE_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let file_name = dest
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(target);
    let tmp = dest.with_file_name(format!(".{file_name}.dl.{}.{seq}", std::process::id()));
    let is_geo_dat = matches!(target, "geoip" | "geosite");
    let total_budget_secs = if is_geo_dat { 90 } else { 30 };
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(total_budget_secs);

    for url in &urls {
        let u = url.trim();
        if u.is_empty() {
            continue;
        }
        let remaining = deadline
            .saturating_duration_since(std::time::Instant::now())
            .as_secs() as u32;
        if remaining < 3 {
            errors.push(format!("deadline exceeded before trying {u}"));
            break;
        }
        let _ = fs::remove_file(&tmp);
        let per_attempt = if is_geo_dat { remaining.min(60) } else { remaining.min(18) };
        match curl_download_with_opts(
            u,
            &tmp,
            gh_proxy,
            socks_proxy,
            per_attempt,
            Some(64 * 1024 * 1024),
        ) {
            Ok(()) => match validate_and_normalize_rule(target, &tmp) {
                Ok((_entries, normalized_opt)) => {
                    if is_geo_dat {
                        if let Some(gv) = geoview_bin {
                            if let Err(gv_err) = verify_geo_dat_with_geoview(gv, target, &tmp) {
                                let _ = fs::remove_file(&tmp);
                                errors.push(format!("{u}: {gv_err}"));
                                continue;
                            }
                        }
                    }
                    if let Some(norm_text) = normalized_opt {
                        let norm_tmp = dest.with_file_name(format!(
                            ".{file_name}.norm.{}.{seq}",
                            std::process::id()
                        ));
                        let write_res = (|| -> Result<(), SubError> {
                            let mut f = File::create(&norm_tmp)?;
                            f.write_all(norm_text.as_bytes())?;
                            f.sync_all()?;
                            fs::rename(&norm_tmp, &dest)?;
                            Ok(())
                        })();
                        let _ = fs::remove_file(&tmp);
                        if let Err(e) = write_res {
                            let _ = fs::remove_file(&norm_tmp);
                            return Err(e);
                        }
                    } else {
                        if let Ok(f) = File::open(&tmp) {
                            let _ = f.sync_all();
                        }
                        // Preserve previous valid .dat as `.bak` atomically before swapping; abort if backup fails
                        if dest.is_file() {
                            let bak = dest.with_extension("dat.bak");
                            let bak_tmp = dest.with_file_name(format!(
                                ".{file_name}.bak.tmp.{}.{seq}",
                                std::process::id()
                            ));
                            let copy_res = (|| -> Result<(), SubError> {
                                fs::copy(&dest, &bak_tmp)?;
                                if let Ok(f) = File::open(&bak_tmp) {
                                    let _ = f.sync_all();
                                }
                                fs::rename(&bak_tmp, &bak)?;
                                Ok(())
                            })();
                            if let Err(e) = copy_res {
                                let _ = fs::remove_file(&bak_tmp);
                                let _ = fs::remove_file(&tmp);
                                return Err(SubError::Invalid(format!(
                                    "failed to back up existing `{target}` before replacement: {e}"
                                )));
                            }
                        }
                        if let Err(e) = fs::rename(&tmp, &dest) {
                            let _ = fs::remove_file(&tmp);
                            return Err(SubError::Io(e));
                        }
                    }
                    return Ok(dest.display().to_string());
                }
                Err(val_err) => {
                    let _ = fs::remove_file(&tmp);
                    errors.push(format!("{u}: {val_err}"));
                }
            },
            Err(e) => {
                let _ = fs::remove_file(&tmp);
                errors.push(format!("{u}: {e}"));
            }
        }
    }
    let _ = fs::remove_file(&tmp);
    if errors.is_empty() {
        Err(SubError::Invalid("no download URL configured".into()))
    } else {
        Err(SubError::Invalid(errors.join(" | ")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rule_validator_rejects_empty_html_wrong_category_and_bad_cidr() {
        let dir = std::env::temp_dir().join(format!("pw_rule_val_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        // Empty file
        let empty = dir.join("empty");
        fs::write(&empty, "").unwrap();
        assert!(validate_downloaded_rule("chnroute", &empty).is_err());

        // HTML 404/error page served with HTTP 200
        let html = dir.join("html");
        fs::write(&html, "<!DOCTYPE html><html><body>502 Bad Gateway</body></html>").unwrap();
        assert!(validate_downloaded_rule("gfwlist", &html).is_err());
        assert!(validate_downloaded_rule("geoip", &html).is_err());

        // Issue 22: 16384 bytes of ASCII 'A' garbage MUST be rejected for geoip/geosite
        let garbage = dir.join("garbage.dat");
        fs::write(&garbage, vec![b'A'; 16 * 1024]).unwrap();
        assert!(validate_downloaded_rule("geosite", &garbage).is_err());
        assert!(validate_downloaded_rule("geoip", &garbage).is_err());

        // Minimal valid protobuf-framed GeoSiteList >= 16 KiB MUST be accepted
        let valid_dat = dir.join("valid_geosite.dat");
        let mut pb = Vec::new();
        for i in 0..400u32 {
            let code = format!("CN-{i:03}");
            let mut entry = Vec::new();
            entry.push(0x0a);
            entry.push(code.len() as u8);
            entry.extend_from_slice(code.as_bytes());
            // Field 2 (domain message bytes) filler so total >= 16 KiB
            entry.push(0x12);
            entry.push(32);
            entry.extend_from_slice(&[b'x'; 32]);
            pb.push(0x0a);
            pb.push(entry.len() as u8);
            pb.extend_from_slice(&entry);
        }
        fs::write(&valid_dat, &pb).unwrap();
        assert!(validate_downloaded_rule("geosite", &valid_dat).is_ok());

        // Issue 21: Valid prefix (>8 entries) with corrupted trailing bytes MUST be rejected!
        let bad_tail = dir.join("bad_tail_geosite.dat");
        let mut pb_tail = pb.clone();
        pb_tail.extend_from_slice(&[0xff, 0xff, 0x41, 0x42]);
        fs::write(&bad_tail, &pb_tail).unwrap();
        assert!(validate_downloaded_rule("geosite", &bad_tail).is_err());

        // Domains fed into chnroute (wrong category)
        let wrong = dir.join("wrong");
        let domains: String = (0..80).map(|i| format!("site{i}.example.com\n")).collect();
        fs::write(&wrong, &domains).unwrap();
        assert!(validate_downloaded_rule("chnroute", &wrong).is_err());
        assert!(validate_downloaded_rule("gfwlist", &wrong).is_ok());

        // Valid IPv4 CIDR list + deduplication
        let cidrs = dir.join("cidrs");
        let mut ipv4s: String = (1..=60).map(|i| format!("10.{i}.0.0/16\n")).collect();
        ipv4s.push_str("10.1.0.0/16\n198.51.100.1/32\n");
        fs::write(&cidrs, &ipv4s).unwrap();
        let (cnt, norm) = validate_and_normalize_rule("chnroute", &cidrs).unwrap();
        assert_eq!(cnt, 61);
        assert!(norm.unwrap().contains("198.51.100.1/32"));
        assert!(validate_downloaded_rule("chnroute6", &cidrs).is_err());

        // Issue 07: Even ONE invalid CIDR (/99 or /33) among 60 valid lines must be rejected with line number!
        let bad_cidr = dir.join("bad_cidr");
        let mut bad_v4 = ipv4s.clone();
        bad_v4.push_str("198.51.100.0/99\n");
        fs::write(&bad_cidr, &bad_v4).unwrap();
        let err = validate_downloaded_rule("chnroute", &bad_cidr)
            .unwrap_err()
            .to_string();
        assert!(err.contains("line 63") && err.contains("/99"), "unexpected err: {err}");

        // Valid IPv6 CIDR list & /129 rejection
        let cidrs6 = dir.join("cidrs6");
        let mut ipv6s: String = (1..=15).map(|i| format!("240e:{i}::/32\n")).collect();
        ipv6s.push_str("2001:db8::1/128\n");
        fs::write(&cidrs6, &ipv6s).unwrap();
        assert_eq!(validate_downloaded_rule("chnroute6", &cidrs6).unwrap(), 16);

        let bad_cidr6 = dir.join("bad_cidr6");
        let mut bad_v6 = ipv6s;
        bad_v6.push_str("2001:db8::/129\n");
        fs::write(&bad_cidr6, &bad_v6).unwrap();
        assert!(validate_downloaded_rule("chnroute6", &bad_cidr6).is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rule_update_guard_blocks_concurrent_same_target() {
        let g1 = RuleUpdateGuard::acquire("gfwlist").unwrap();
        assert!(RuleUpdateGuard::acquire("gfwlist").is_err());
        let g2 = RuleUpdateGuard::acquire("chnroute").unwrap();
        drop(g1);
        drop(g2);
        assert!(RuleUpdateGuard::acquire("gfwlist").is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn ensure_geo_srs_rebuilds_when_dat_changes_and_preserves_cache_on_failure() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!("pw_geo_srs_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let asset_dir = dir.join("assets");
        let srs_dir = dir.join("srs");
        fs::create_dir_all(&asset_dir).unwrap();
        fs::create_dir_all(&srs_dir).unwrap();

        // Mock geoview: copies input contents + tag to output, or exits 1 if input contains "CORRUPT"
        let mock_gv = dir.join("geoview");
        let count_file = dir.join("convert_count");
        let script = format!(
            "#!/bin/sh\nin=\"\"\nout=\"\"\ntag=\"\"\nwhile [ $# -gt 0 ]; do\n  case \"$1\" in\n    -input) in=\"$2\"; shift 2 ;;\n    -output) out=\"$2\"; shift 2 ;;\n    -list) tag=\"$2\"; shift 2 ;;\n    *) shift ;;\n  esac\ndone\necho x >> \"{}\"\nif grep -q CORRUPT \"$in\"; then\n  echo 'corrupt dat' >&2\n  exit 1\nfi\ncat \"$in\" > \"$out\"\necho \":$tag\" >> \"$out\"\n",
            count_file.display()
        );
        fs::write(&mock_gv, script).unwrap();
        fs::set_permissions(&mock_gv, fs::Permissions::from_mode(0o755)).unwrap();

        let geosite_dat = asset_dir.join("geosite.dat");
        fs::write(&geosite_dat, b"DAT_V1").unwrap();

        let mut apps = AppConfig::default();
        apps.geoview_file = mock_gv.display().to_string();
        let mut rules = RulesConfig::default();
        rules.v2ray_location_asset = asset_dir.display().to_string();
        let tags = vec!["cn".to_string()];

        // 1st run: converts DAT_V1
        ensure_geo_srs(&apps, &rules, &srs_dir, &tags, &[]).unwrap();
        let out_srs = srs_dir.join("geosite-cn.srs");
        assert_eq!(fs::read_to_string(&out_srs).unwrap(), "DAT_V1:cn\n");
        assert_eq!(fs::read_to_string(&count_file).unwrap().lines().count(), 1);

        // 2nd run with unchanged DAT_V1: skipped (no redundant convert!)
        ensure_geo_srs(&apps, &rules, &srs_dir, &tags, &[]).unwrap();
        assert_eq!(fs::read_to_string(&count_file).unwrap().lines().count(), 1);

        // 3rd run after updating geosite.dat to DAT_V2: automatically rebuilds!
        fs::write(&geosite_dat, b"DAT_V2_UPDATED").unwrap();
        ensure_geo_srs(&apps, &rules, &srs_dir, &tags, &[]).unwrap();
        assert_eq!(fs::read_to_string(&out_srs).unwrap(), "DAT_V2_UPDATED:cn\n");
        assert_eq!(fs::read_to_string(&count_file).unwrap().lines().count(), 2);

        // 4th run with corrupt dat: returns Err AND preserves existing valid V2 .srs cache!
        fs::write(&geosite_dat, b"CORRUPT_DAT").unwrap();
        assert!(ensure_geo_srs(&apps, &rules, &srs_dir, &tags, &[]).is_err());
        assert_eq!(fs::read_to_string(&out_srs).unwrap(), "DAT_V2_UPDATED:cn\n");

        let _ = fs::remove_dir_all(&dir);
    }
}
