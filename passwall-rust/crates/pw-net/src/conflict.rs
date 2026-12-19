use crate::nft::TPROXY_MARK;
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::process::Command;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ConflictReport {
    pub has_conflict: bool,
    pub conflicts: Vec<String>,
}

/// Detect active proxy/transparent-proxy services that would collide with `passwall-rs`
/// using the default routing table (101).
pub fn detect_conflicts() -> ConflictReport {
    detect_conflicts_for_table(101)
}

/// Detect active proxy/transparent-proxy services or foreign policy routing entries
/// that would collide with `passwall-rs` on `route_table`.
/// Never stops other services or modifies network state.
pub fn detect_conflicts_for_table(route_table: u32) -> ConflictReport {
    let mut conflicts = Vec::new();

    // 1. Check if legacy luci-app-passwall nftables table `inet passwall` has active proxy chains/rules.
    // Note: stopped legacy PassWall may retain an empty/set-only `inet passwall` table for caching.
    if let Ok(out) = Command::new("nft")
        .args(["list", "table", "inet", "passwall"])
        .output()
    {
        if out.status.success() {
            let body = String::from_utf8_lossy(&out.stdout);
            if body.contains("tproxy ") || body.contains("redirect to :") {
                conflicts.push(
                    "Legacy PassWall nftables table (inet passwall) has active proxy rules. Stop /etc/init.d/passwall before starting passwall-rs.".into(),
                );
            }
        }
    }

    // 2. Check if standalone `tachyon` daemon (/usr/bin/tachyon daemon) is running.
    if is_process_matching("/usr/bin/tachyon daemon") {
        conflicts.push(
            "Standalone tachyon daemon (/etc/init.d/tachyon) is currently running. Stop it before starting passwall-rs to avoid DNS/TProxy conflicts.".into(),
        );
    }

    // 3. Check if legacy passwall managed binaries are running.
    if Path::new("/tmp/etc/passwall/bin").exists() && is_process_matching("/tmp/etc/passwall/bin/") {
        conflicts.push(
            "Legacy PassWall proxy processes (/tmp/etc/passwall/bin/) are currently running. Stop /etc/init.d/passwall first.".into(),
        );
    }

    // 4. Check if another service already uses `route_table` in IPv4/IPv6 policy rules or routes.
    if route_table != 0 && !matches!(route_table, 253 | 254 | 255) {
        let tbl = route_table.to_string();
        let aliases = read_rt_table_aliases(route_table);
        let v4_rules = cmd_stdout("ip", &["rule", "list"]);
        let v6_rules = cmd_stdout("ip", &["-6", "rule", "list"]);
        let v4_routes = cmd_stdout("ip", &["route", "show", "table", &tbl]);
        let v6_routes = cmd_stdout("ip", &["-6", "route", "show", "table", &tbl]);
        conflicts.extend(find_foreign_route_table_conflicts_with_aliases(
            route_table,
            &aliases,
            &v4_rules,
            &v6_rules,
            &v4_routes,
            &v6_routes,
        ));
    }

    ConflictReport {
        has_conflict: !conflicts.is_empty(),
        conflicts,
    }
}

/// Inspect captured `ip rule list` and `ip route show table <T>` output to detect
/// rules or routes in `route_table` that do not belong to PassWall-RS.
pub fn find_foreign_route_table_conflicts(
    route_table: u32,
    v4_rules: &str,
    v6_rules: &str,
    v4_routes: &str,
    v6_routes: &str,
) -> Vec<String> {
    find_foreign_route_table_conflicts_with_aliases(
        route_table,
        &[],
        v4_rules,
        v6_rules,
        v4_routes,
        v6_routes,
    )
}

/// Same as `find_foreign_route_table_conflicts`, also matching symbolic `/etc/iproute2/rt_tables` aliases.
pub fn find_foreign_route_table_conflicts_with_aliases(
    route_table: u32,
    aliases: &[String],
    v4_rules: &str,
    v6_rules: &str,
    v4_routes: &str,
    v6_routes: &str,
) -> Vec<String> {
    let mut out = Vec::new();
    let tbl = route_table.to_string();

    let mut has_own_v4_rule = false;
    let mut has_own_v6_rule = false;

    for (family, rules, own_flag) in [
        ("IPv4", v4_rules, &mut has_own_v4_rule),
        ("IPv6", v6_rules, &mut has_own_v6_rule),
    ] {
        let mut reported = false;
        for line in rules.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if rule_targets_table(trimmed, &tbl, aliases) {
                if is_own_fwmark_rule(trimmed) {
                    *own_flag = true;
                } else if !reported {
                    out.push(format!(
                        "{family} policy routing table {tbl} is already referenced by another rule (`{trimmed}`). Configure a different forwarding.route_table."
                    ));
                    reported = true;
                }
            }
        }
    }

    for (family, routes, has_own_rule) in [
        ("IPv4", v4_routes, has_own_v4_rule),
        ("IPv6", v6_routes, has_own_v6_rule),
    ] {
        for line in routes.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let is_owned = has_own_rule && is_own_tproxy_local_route(trimmed);
            if !is_owned {
                out.push(format!(
                    "{family} routing table {tbl} contains a non-PassWall route (`{trimmed}`). Configure a different forwarding.route_table."
                ));
                break;
            }
        }
    }

    out
}

fn read_rt_table_aliases(route_table: u32) -> Vec<String> {
    let Ok(text) = std::fs::read_to_string("/etc/iproute2/rt_tables") else {
        return Vec::new();
    };
    parse_rt_table_aliases(route_table, &text)
}

pub fn parse_rt_table_aliases(route_table: u32, rt_tables_text: &str) -> Vec<String> {
    let mut aliases = Vec::new();
    for line in rt_tables_text.lines() {
        let clean = line.split('#').next().unwrap_or("").trim();
        let mut parts = clean.split_whitespace();
        if let (Some(num_s), Some(name)) = (parts.next(), parts.next()) {
            if num_s.parse::<u32>().ok() == Some(route_table) && !name.is_empty() {
                aliases.push(name.to_string());
            }
        }
    }
    aliases
}

fn rule_targets_table(line: &str, tbl: &str, aliases: &[String]) -> bool {
    let tokens: Vec<&str> = line.split_whitespace().collect();
    tokens.windows(2).any(|w| {
        (w[0] == "lookup" || w[0] == "table")
            && (w[1] == tbl || aliases.iter().any(|a| a == w[1]))
    })
}

fn is_own_fwmark_rule(line: &str) -> bool {
    let own_val = u32::from_str_radix(TPROXY_MARK.trim_start_matches("0x"), 16).unwrap_or(0);
    let tokens: Vec<&str> = line.split_whitespace().collect();
    for w in tokens.windows(2) {
        if w[0] == "fwmark" {
            let raw = w[1].split('/').next().unwrap_or(w[1]);
            let parsed = if let Some(hex) = raw.strip_prefix("0x").or_else(|| raw.strip_prefix("0X")) {
                u32::from_str_radix(hex, 16).ok()
            } else {
                raw.parse::<u32>().ok()
            };
            if parsed == Some(own_val) {
                return true;
            }
        }
    }
    false
}

fn is_own_tproxy_local_route(line: &str) -> bool {
    let tokens: Vec<&str> = line.split_whitespace().collect();
    if tokens.len() < 4 || tokens[0] != "local" {
        return false;
    }
    let dst_ok = matches!(tokens[1], "default" | "0.0.0.0/0" | "::/0");
    let dev_lo = tokens.windows(2).any(|w| w[0] == "dev" && w[1] == "lo");
    dst_ok && dev_lo
}

fn cmd_stdout(bin: &str, args: &[&str]) -> String {
    Command::new(bin)
        .args(args)
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        .unwrap_or_default()
}

fn is_process_matching(needle: &str) -> bool {
    let Ok(entries) = std::fs::read_dir("/proc") else {
        return false;
    };
    let my_pid = std::process::id();
    for entry in entries.flatten() {
        let fname = entry.file_name();
        let Some(pid_str) = fname.to_str() else {
            continue;
        };
        let Ok(pid) = pid_str.parse::<u32>() else {
            continue;
        };
        if pid == my_pid {
            continue;
        }
        let cmdline_path = entry.path().join("cmdline");
        if let Ok(bytes) = std::fs::read(&cmdline_path) {
            let cmd = bytes
                .split(|b| *b == 0)
                .filter(|s| !s.is_empty())
                .map(|s| String::from_utf8_lossy(s))
                .collect::<Vec<_>>()
                .join(" ");
            if cmd.contains(needle) {
                return true;
            }
        }
    }
    false
}
