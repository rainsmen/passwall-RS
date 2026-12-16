use serde::{Deserialize, Serialize};
use std::path::Path;
use std::process::Command;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ConflictReport {
    pub has_conflict: bool,
    pub conflicts: Vec<String>,
}

/// Detect active proxy/transparent-proxy services that would collide with `passwall-rs`
/// (never stops them automatically; returns clear actionable messages).
pub fn detect_conflicts() -> ConflictReport {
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

    ConflictReport {
        has_conflict: !conflicts.is_empty(),
        conflicts,
    }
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
