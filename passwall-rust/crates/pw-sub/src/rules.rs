use crate::SubError;
use crate::component::curl_download_with_timeout;
use pw_model::{AppConfig, RulesConfig};
use std::fs;
use std::path::Path;
use std::process::Command;

/// Ensure required `geosite-*` and `geoip-*` `.srs` files exist using `geoview`.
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

    for tag in geosite_tags {
        let out_srs = srs_dir.join(format!("geosite-{tag}.srs"));
        if !out_srs.exists() && geosite_dat.exists() {
            convert_one(&apps.geoview_file, "geosite", &geosite_dat, tag, &out_srs)?;
        }
    }
    for tag in geoip_tags {
        let out_srs = srs_dir.join(format!("geoip-{tag}.srs"));
        if !out_srs.exists() && geoip_dat.exists() {
            convert_one(&apps.geoview_file, "geoip", &geoip_dat, tag, &out_srs)?;
        }
    }
    Ok(())
}

fn convert_one(
    geoview_bin: &str,
    geo_type: &str,
    input: &Path,
    tag: &str,
    output: &Path,
) -> Result<(), SubError> {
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
            &output.display().to_string(),
            "-lowmem=true",
        ])
        .output()?;
    if !out.status.success() {
        return Err(SubError::Invalid(format!(
            "geoview convert {geo_type}:{tag} failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    Ok(())
}

/// Update one rule list (`gfwlist`, `chnroute`, `chnroute6`, `chnlist`, `geoip`, `geosite`).
pub fn update_rule(target: &str, rules: &RulesConfig, gh_proxy: &str) -> Result<String, SubError> {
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

    let mut last_err = None;
    let tmp = dest.with_extension("download.tmp");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(16);
    for url in &urls {
        if url.trim().is_empty() {
            continue;
        }
        let remaining = deadline
            .saturating_duration_since(std::time::Instant::now())
            .as_secs() as u32;
        if remaining < 3 {
            break;
        }
        match curl_download_with_timeout(url, &tmp, gh_proxy, remaining.min(14)) {
            Ok(()) => {
                fs::rename(&tmp, &dest)?;
                return Ok(dest.display().to_string());
            }
            Err(e) => {
                let _ = fs::remove_file(&tmp);
                last_err = Some(e);
            }
        }
    }
    Err(last_err.unwrap_or_else(|| SubError::Invalid("no download URL configured".into())))
}
