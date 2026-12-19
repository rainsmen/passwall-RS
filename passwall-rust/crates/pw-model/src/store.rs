use crate::{
    AclRule, GlobalConfig, ModelError, Node, ShuntRule, SocksService, StoreSnapshot, Subscription,
};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};

static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

const MAX_BACKUPS_TO_KEEP: usize = 3;

const SNAPSHOT_FILES: [&str; 6] = [
    "config.toml",
    "nodes.json",
    "shunt_rules.json",
    "acls.json",
    "socks.json",
    "subscriptions.json",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
struct TxFileRecord {
    name: String,
    existed_before: bool,
    #[serde(default)]
    prev_len: u64,
    #[serde(default)]
    prev_fnv64: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct TxManifest {
    version: u32,
    target_ver: String,
    prev_dir: String,
    files: Vec<TxFileRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct BackupManifest {
    version: u32,
    files: Vec<TxFileRecord>,
}

const BACKUP_MANIFEST_FILE: &str = "backup_manifest.json";

pub fn content_revision_hex(bytes: &[u8]) -> String {
    format!("{:016x}", fnv1a_64(bytes))
}

fn is_safe_snap_child_name(name: &str) -> bool {
    !name.is_empty() && !name.contains('/') && !name.contains("..") && name != "."
}

fn unique_snap_name(snap_dir: &Path, prefix: &str) -> String {
    let pid = std::process::id();
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    loop {
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let candidate = format!("{prefix}_{nanos}_{pid}_{seq}");
        if !snap_dir.join(&candidate).exists() {
            return candidate;
        }
    }
}

fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf29ce484222325;
    for &b in bytes {
        hash ^= b as u64;
        hash = hash.wrapping_mul(0x100000001b3);
    }
    hash
}

#[cfg(unix)]
unsafe extern "C" {
    fn flock(fd: i32, operation: i32) -> i32;
}

#[cfg(unix)]
const LOCK_EX: i32 = 2;
#[cfg(unix)]
const LOCK_UN: i32 = 8;

// Safe wrapper that holds both an in-process per-path mutex and a cross-process flock.
struct ProcessAndFileLock {
    #[cfg(unix)]
    file: Option<File>,
    // Drop order in Rust: fields drop in declaration order, so `file` unlocks flock BEFORE `_in_proc` releases mutex.
    _in_proc: InProcLockGuard,
}

struct InProcLockGuard {
    key: PathBuf,
}

// Re-entrancy-safe (non-reentrant) per-root lock using a small mutex-protected busy set + condvar,
// avoiding any self-referential MutexGuard lifetime issues.
static BUSY_ROOTS: OnceLock<(Mutex<HashMap<PathBuf, bool>>, std::sync::Condvar)> = OnceLock::new();

impl InProcLockGuard {
    fn acquire(root: &Path) -> Self {
        let key = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
        let (lock, cvar) = BUSY_ROOTS.get_or_init(|| (Mutex::new(HashMap::new()), std::sync::Condvar::new()));
        let mut map = lock.lock().unwrap_or_else(|e| e.into_inner());
        while map.get(&key).copied().unwrap_or(false) {
            map = cvar.wait(map).unwrap_or_else(|e| e.into_inner());
        }
        map.insert(key.clone(), true);
        Self { key }
    }
}

impl Drop for InProcLockGuard {
    fn drop(&mut self) {
        if let Some((lock, cvar)) = BUSY_ROOTS.get() {
            let mut map = lock.lock().unwrap_or_else(|e| e.into_inner());
            map.remove(&self.key);
            cvar.notify_all();
        }
    }
}

#[cfg(unix)]
impl Drop for ProcessAndFileLock {
    fn drop(&mut self) {
        if let Some(ref f) = self.file {
            use std::os::unix::io::AsRawFd;
            unsafe {
                let _ = flock(f.as_raw_fd(), LOCK_UN);
            }
        }
    }
}

fn acquire_store_lock(root: &Path, create_dir: bool) -> Result<Option<ProcessAndFileLock>, ModelError> {
    if !root.exists() {
        if !create_dir {
            return Ok(None);
        }
        fs::create_dir_all(root)?;
    }
    let in_proc = InProcLockGuard::acquire(root);

    #[cfg(unix)]
    let file = {
        use std::os::unix::io::AsRawFd;
        let lock_path = root.join(".store.lock");
        let f = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&lock_path)?;
        loop {
            let rc = unsafe { flock(f.as_raw_fd(), LOCK_EX) };
            if rc == 0 {
                break;
            }
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(ModelError::Io(err));
        }
        Some(f)
    };

    Ok(Some(ProcessAndFileLock {
        #[cfg(unix)]
        file,
        _in_proc: in_proc,
    }))
}

#[derive(Debug, Clone)]
pub struct Store {
    root: PathBuf,
}

impl Store {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    fn snapshots_dir(&self) -> PathBuf {
        self.root.join(".snapshots")
    }

    pub fn ensure_dir(&self) -> Result<(), ModelError> {
        fs::create_dir_all(&self.root)?;
        fs::create_dir_all(self.root.join("rules"))?;
        Ok(())
    }

    /// Acquire the store lock and recover any interrupted multi-file transaction.
    /// Must be called on startup before reading enabled flags or serving config APIs.
    pub fn recover_interrupted_tx(&self) -> Result<(), ModelError> {
        let Some(_lock) = acquire_store_lock(&self.root, false)? else {
            return Ok(());
        };
        self.recover_interrupted_tx_locked()
    }

    fn recover_interrupted_tx_locked(&self) -> Result<(), ModelError> {
        let snap_dir = self.snapshots_dir();
        let pending = snap_dir.join("tx_pending");
        if !pending.exists() {
            return Ok(());
        }

        let raw = fs::read_to_string(&pending)?;
        let trimmed = raw.trim();

        // Modern JSON TxManifest format (version >= 2)
        if let Ok(manifest) = serde_json::from_str::<TxManifest>(trimmed) {
            let cur_ptr = fs::read_to_string(snap_dir.join("current"))
                .ok()
                .map(|s| s.trim().to_string())
                .unwrap_or_default();

            if is_safe_snap_child_name(&manifest.target_ver) && cur_ptr == manifest.target_ver {
                // Already passed the single commit point (`current` points to `target_ver`).
                // Idempotently roll forward from `target_ver` so all top-level files match.
                let target_dir = snap_dir.join(&manifest.target_ver);
                if !SNAPSHOT_FILES.iter().all(|f| target_dir.join(f).is_file()) {
                    return Err(ModelError::Invalid(format!(
                        "interrupted transaction '{}' passed commit point, but staged target '{}' is incomplete; preserving tx_pending",
                        pending.display(),
                        manifest.target_ver
                    )));
                }
                for name in SNAPSHOT_FILES {
                    let bytes = fs::read(target_dir.join(name))?;
                    write_atomic(&self.root.join(name), &bytes)?;
                }
                sync_dir_path(&self.root)?;
                fs::remove_file(&pending)?;
                if is_safe_snap_child_name(&manifest.prev_dir) {
                    let _ = fs::remove_dir_all(snap_dir.join(&manifest.prev_dir));
                }
                self.prune_old_snapshots_locked(&manifest.target_ver);
                return Ok(());
            }

            // Did NOT pass commit point: roll back to exact pre-transaction state (including missing files).
            rollback_from_manifest(&self.root, &snap_dir, &manifest)?;
            sync_dir_path(&self.root)?;
            fs::remove_file(&pending)?;
            if is_safe_snap_child_name(&manifest.prev_dir) {
                let _ = fs::remove_dir_all(snap_dir.join(&manifest.prev_dir));
            }
            if is_safe_snap_child_name(&manifest.target_ver) && cur_ptr != manifest.target_ver {
                let _ = fs::remove_dir_all(snap_dir.join(&manifest.target_ver));
            }
            return Ok(());
        }

        // Legacy plain-text `tx_pending` without manifest:
        // Only recover if the referenced snapshot directory has all 6 files intact.
        // If original state cannot be verified, preserve `tx_pending` and return Err!
        if !trimmed.is_empty()
            && !trimmed.contains('/')
            && !trimmed.contains("..")
            && snap_dir.join(trimmed).is_dir()
        {
            let legacy_dir = snap_dir.join(trimmed);
            if SNAPSHOT_FILES.iter().all(|f| legacy_dir.join(f).is_file()) {
                for name in SNAPSHOT_FILES {
                    let bytes = fs::read(legacy_dir.join(name))?;
                    write_atomic(&self.root.join(name), &bytes)?;
                }
                sync_dir_path(&self.root)?;
                fs::remove_file(&pending)?;
                return Ok(());
            }
        }

        Err(ModelError::Invalid(format!(
            "unrecoverable interrupted transaction marker at '{}': original state cannot be verified; preserving marker for manual inspection",
            pending.display()
        )))
    }

    pub fn load_snapshot(&self) -> Result<StoreSnapshot, ModelError> {
        let Some(_lock) = acquire_store_lock(&self.root, false)? else {
            return Ok(StoreSnapshot {
                config: GlobalConfig::with_defaults(),
                ..Default::default()
            });
        };
        self.recover_interrupted_tx_locked()?;
        load_snapshot_from_dir(&self.root)
    }

    /// Persist a full 6-file snapshot atomically with cross-process locking and single commit point:
    /// 1. Acquire store lock and ensure no unresolved `tx_pending` exists.
    /// 2. Encode all 6 files and pre-check destination paths.
    /// 3. Stage & fsync all 6 files into `.snapshots/v_*`.
    /// 4. Snapshot exact pre-transaction state (recording `existed_before` strictly via `NotFound`,
    ///    aborting on any read I/O error) and checksums into `.snapshots/prev_*` + `tx_pending` manifest.
    /// 5. Project all 6 files and commit `.snapshots/current` (single commit point).
    /// 6. On ANY error prior to or during `.snapshots/current` update, roll back top-level files
    ///    immediately; remove `tx_pending` ONLY if rollback itself succeeds completely.
    pub fn save_snapshot(&self, snap: &StoreSnapshot) -> Result<(), ModelError> {
        self.ensure_dir()?;
        let _lock = acquire_store_lock(&self.root, true)?;
        self.save_snapshot_locked(snap)
    }

    fn save_snapshot_locked(&self, snap: &StoreSnapshot) -> Result<(), ModelError> {
        self.recover_interrupted_tx_locked()?;
        let snap_dir = self.snapshots_dir();
        fs::create_dir_all(&snap_dir)?;

        let encoded = encode_snapshot_files(snap)?;

        // Fail fast before mutating anything if any destination path is a directory
        for (name, _) in &encoded {
            let dest = self.root.join(name);
            if dest.is_dir() {
                return Err(ModelError::Io(io::Error::new(
                    io::ErrorKind::IsADirectory,
                    format!("destination path {} is a directory", dest.display()),
                )));
            }
        }

        let ver_name = unique_snap_name(&snap_dir, "v");
        let stage_dir = snap_dir.join(&ver_name);
        write_snapshot_dir(&stage_dir, &encoded)?;

        // Capture exact pre-transaction state; ONLY NotFound may mark existed_before = false
        let prev_name = unique_snap_name(&snap_dir, "prev");
        let prev_dir = snap_dir.join(&prev_name);
        fs::create_dir_all(&prev_dir)?;
        let mut file_records = Vec::with_capacity(encoded.len());
        for (name, _) in &encoded {
            let dest = self.root.join(name);
            match fs::read(&dest) {
                Ok(bytes) => {
                    if let Err(e) = write_and_sync_file(&prev_dir.join(name), &bytes) {
                        let _ = fs::remove_dir_all(&stage_dir);
                        let _ = fs::remove_dir_all(&prev_dir);
                        return Err(e);
                    }
                    file_records.push(TxFileRecord {
                        name: (*name).to_string(),
                        existed_before: true,
                        prev_len: bytes.len() as u64,
                        prev_fnv64: fnv1a_64(&bytes),
                    });
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    file_records.push(TxFileRecord {
                        name: (*name).to_string(),
                        existed_before: false,
                        prev_len: 0,
                        prev_fnv64: 0,
                    });
                }
                Err(e) => {
                    // Read error on existing file: abort before touching anything!
                    let _ = fs::remove_dir_all(&stage_dir);
                    let _ = fs::remove_dir_all(&prev_dir);
                    return Err(ModelError::Io(e));
                }
            }
        }
        sync_dir_path(&prev_dir)?;

        let manifest = TxManifest {
            version: 2,
            target_ver: ver_name.clone(),
            prev_dir: prev_name.clone(),
            files: file_records,
        };
        let manifest_bytes = serde_json::to_vec_pretty(&manifest)?;
        let pending_path = snap_dir.join("tx_pending");
        if let Err(e) = write_atomic(&pending_path, &manifest_bytes) {
            // Issue 01: If rename succeeded and only dir fsync failed, `tx_pending` is already on disk!
            // Never delete `prev_dir` while `tx_pending` still exists, otherwise recovery gets bricked.
            if pending_path.exists() {
                if fs::remove_file(&pending_path).is_ok() {
                    let _ = sync_dir_path(&snap_dir);
                    let _ = fs::remove_dir_all(&stage_dir);
                    let _ = fs::remove_dir_all(&prev_dir);
                }
            } else {
                let _ = fs::remove_dir_all(&stage_dir);
                let _ = fs::remove_dir_all(&prev_dir);
            }
            return Err(e);
        }

        // Preserve nodes.json.bak if valid
        backup_if_valid_json::<Vec<Node>>(&self.root.join("nodes.json"));

        // Capture prior `current` pointer so rollback can cleanly restore it if `current` rename
        // succeeded before a subsequent directory fsync error.
        let current_path = snap_dir.join("current");
        let old_current_bytes = fs::read(&current_path).ok();

        // Project all 6 files + atomically commit `current` pointer (single commit point).
        // Any error before or at `current` update triggers immediate rollback.
        let commit_res: Result<(), ModelError> = (|| {
            for (name, bytes) in &encoded {
                let dest = self.root.join(name);
                write_atomic(&dest, bytes)?;
            }
            write_atomic(&current_path, ver_name.as_bytes())?;
            Ok(())
        })();

        if let Err(commit_err) = commit_res {
            // Roll back all top-level files immediately so callers never observe half/new state
            match rollback_from_manifest(&self.root, &snap_dir, &manifest) {
                Ok(()) => {
                    if let Err(sync_err) = sync_dir_path(&self.root) {
                        return Err(ModelError::Invalid(format!(
                            "snapshot commit failed ({commit_err}); rollback files restored but dir sync failed ({sync_err}); preserving tx_pending"
                        )));
                    }
                    // If `current` was already renamed to `ver_name` before fsync EIO (or cannot be verified),
                    // restore old `current`; if restoration fails, preserve `tx_pending` and `stage_dir`!
                    let mut current_restored_cleanly = true;
                    match fs::read_to_string(&current_path) {
                        Ok(s) if s.trim() == ver_name => {
                            let restore_cur = match &old_current_bytes {
                                Some(old_b) => write_atomic(&current_path, old_b).is_ok(),
                                None => match fs::remove_file(&current_path) {
                                    Ok(()) => true,
                                    Err(e) if e.kind() == io::ErrorKind::NotFound => true,
                                    Err(_) => false,
                                },
                            };
                            if !restore_cur {
                                current_restored_cleanly = false;
                            }
                        }
                        Ok(_) => {}
                        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                        Err(_) => {
                            current_restored_cleanly = false;
                        }
                    }
                    if !current_restored_cleanly {
                        return Err(ModelError::Invalid(format!(
                            "snapshot commit failed ({commit_err}); could not verify/restore `.snapshots/current`; preserving tx_pending and staged dirs"
                        )));
                    }
                    // Only remove prev_dir / stage_dir AFTER `current` is verified and `tx_pending` is removed
                    match fs::remove_file(&pending_path) {
                        Ok(()) => {
                            let _ = sync_dir_path(&snap_dir);
                            let _ = fs::remove_dir_all(&stage_dir);
                            let _ = fs::remove_dir_all(&prev_dir);
                            return Err(commit_err);
                        }
                        Err(rm_err) => {
                            return Err(ModelError::Invalid(format!(
                                "snapshot commit failed ({commit_err}); rollback succeeded but clearing tx_pending failed ({rm_err}); preserving prev_dir"
                            )));
                        }
                    }
                }
                Err(rb_err) => {
                    // Keep tx_pending and prev_dir intact so next startup/recovery can retry!
                    return Err(ModelError::Invalid(format!(
                        "snapshot commit failed ({commit_err}) and rollback also failed ({rb_err}); preserving tx_pending"
                    )));
                }
            }
        }

        // Committed cleanly: remove pending marker and persist directory metadata before dropping prev_dir
        fs::remove_file(&pending_path)?;
        sync_dir_path(&snap_dir)?;
        let _ = fs::remove_dir_all(&prev_dir);
        self.prune_old_snapshots_locked(&ver_name);
        Ok(())
    }

    /// Persist a full validated `last_good` snapshot only if its serialized content changed
    /// compared to the currently stored `last_good` snapshot (reduces Flash wear).
    /// Returns `Ok(true)` if written, `Ok(false)` if unchanged and skipped.
    pub fn save_last_good_snapshot_if_changed(
        &self,
        snap: &StoreSnapshot,
    ) -> Result<bool, ModelError> {
        self.ensure_dir()?;
        let _lock = acquire_store_lock(&self.root, true)?;
        let snap_dir = self.snapshots_dir();
        fs::create_dir_all(&snap_dir)?;

        let encoded = encode_snapshot_files(snap)?;

        // Check whether existing `last_good` already has byte-identical contents
        let old_lg = fs::read_to_string(snap_dir.join("last_good"))
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());

        if let Some(ref cur_lg) = old_lg {
            let cur_dir = snap_dir.join(cur_lg);
            if cur_dir.is_dir() && snapshot_dir_matches(&cur_dir, &encoded) {
                return Ok(false);
            }
        }

        let lg_name = unique_snap_name(&snap_dir, "lg");
        let lg_dir = snap_dir.join(&lg_name);
        write_snapshot_dir(&lg_dir, &encoded)?;

        write_atomic(&snap_dir.join("last_good"), lg_name.as_bytes())?;
        if let Some(old) = old_lg {
            if old != lg_name {
                let _ = fs::remove_dir_all(snap_dir.join(old));
            }
        }
        Ok(true)
    }

    /// Persist a full validated `last_good` snapshot so daemon restarts can fall back
    /// even when the user's latest draft on disk fails validation or activation.
    pub fn save_last_good_snapshot(&self, snap: &StoreSnapshot) -> Result<(), ModelError> {
        let _ = self.save_last_good_snapshot_if_changed(snap)?;
        Ok(())
    }

    /// Load the last health-checked working snapshot, if one was persisted.
    pub fn load_last_good_snapshot(&self) -> Result<Option<StoreSnapshot>, ModelError> {
        let Some(_lock) = acquire_store_lock(&self.root, false)? else {
            return Ok(None);
        };
        let snap_dir = self.snapshots_dir();
        let ptr_path = snap_dir.join("last_good");
        let name = match fs::read_to_string(&ptr_path) {
            Ok(s) => s.trim().to_string(),
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(ModelError::Io(e)),
        };
        if name.is_empty() {
            return Ok(None);
        }
        let dir = snap_dir.join(&name);
        if !dir.is_dir() {
            return Ok(None);
        }
        load_snapshot_from_dir(&dir).map(Some)
    }

    /// Execute a full read -> optional backup -> transform -> atomic save cycle under ONE
    /// cross-process store lock, preventing concurrent CLI/API writers from losing updates.
    pub fn update_snapshot<F, R>(&self, backup_label: Option<&str>, f: F) -> Result<(R, Option<PathBuf>), ModelError>
    where
        F: FnOnce(StoreSnapshot) -> Result<(StoreSnapshot, R), ModelError>,
    {
        self.ensure_dir()?;
        let _lock = acquire_store_lock(&self.root, true)?;
        self.recover_interrupted_tx_locked()?;
        let existing = load_snapshot_from_dir(&self.root)?;
        let (next_snap, extra) = f(existing)?;
        let backup_path = if let Some(label) = backup_label {
            self.backup_full_snapshot_locked(label)?
        } else {
            None
        };
        self.save_snapshot_locked(&next_snap)?;
        Ok((extra, backup_path))
    }

    /// Save a complete, integrity-checked backup copy of existing top-level config files under
    /// `.snapshots/backup_<label>_*` via temp-dir staging + manifest + atomic directory rename.
    pub fn backup_full_snapshot(&self, label: &str) -> Result<Option<PathBuf>, ModelError> {
        let Some(_lock) = acquire_store_lock(&self.root, false)? else {
            return Ok(None);
        };
        self.recover_interrupted_tx_locked()?;
        self.backup_full_snapshot_locked(label)
    }

    fn backup_full_snapshot_locked(&self, label: &str) -> Result<Option<PathBuf>, ModelError> {
        let has_any = SNAPSHOT_FILES.iter().any(|f| self.root.join(f).is_file());
        if !has_any {
            return Ok(None);
        }
        let snap_dir = self.snapshots_dir();
        fs::create_dir_all(&snap_dir)?;
        let ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let safe_label: String = label
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() || c == '_' || c == '-' { c } else { '_' })
            .collect();
        let pid = std::process::id();
        let final_name = format!("backup_{safe_label}_{ts:012}_{pid}_{seq:06}");
        let tmp_name = format!(".tmp_backup_{safe_label}_{ts:012}_{pid}_{seq:06}");
        let tmp_dir = snap_dir.join(&tmp_name);
        let final_dir = snap_dir.join(&final_name);

        let _ = fs::remove_dir_all(&tmp_dir);
        fs::create_dir_all(&tmp_dir)?;

        let mut records = Vec::with_capacity(SNAPSHOT_FILES.len());
        for name in SNAPSHOT_FILES {
            let src = self.root.join(name);
            match fs::read(&src) {
                Ok(bytes) => {
                    if let Err(e) = write_and_sync_file(&tmp_dir.join(name), &bytes) {
                        let _ = fs::remove_dir_all(&tmp_dir);
                        return Err(e);
                    }
                    records.push(TxFileRecord {
                        name: name.to_string(),
                        existed_before: true,
                        prev_len: bytes.len() as u64,
                        prev_fnv64: fnv1a_64(&bytes),
                    });
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    records.push(TxFileRecord {
                        name: name.to_string(),
                        existed_before: false,
                        prev_len: 0,
                        prev_fnv64: 0,
                    });
                }
                Err(e) => {
                    let _ = fs::remove_dir_all(&tmp_dir);
                    return Err(ModelError::Io(e));
                }
            }
        }
        let manifest = BackupManifest {
            version: 1,
            files: records,
        };
        let manifest_bytes = serde_json::to_vec_pretty(&manifest)?;
        if let Err(e) = write_and_sync_file(&tmp_dir.join(BACKUP_MANIFEST_FILE), &manifest_bytes) {
            let _ = fs::remove_dir_all(&tmp_dir);
            return Err(e);
        }
        if let Err(e) = sync_dir_path(&tmp_dir) {
            let _ = fs::remove_dir_all(&tmp_dir);
            return Err(ModelError::Io(e));
        }
        if let Err(e) = fs::rename(&tmp_dir, &final_dir) {
            let _ = fs::remove_dir_all(&tmp_dir);
            return Err(ModelError::Io(e));
        }
        sync_dir_path(&snap_dir)?;
        self.prune_old_backups_locked(MAX_BACKUPS_TO_KEEP);
        Ok(Some(final_dir))
    }

    /// List available complete & integrity-verified `backup_*` directory names (newest first).
    /// Incomplete or corrupted backup directories are excluded.
    pub fn list_backups(&self) -> Result<Vec<String>, ModelError> {
        let Some(_lock) = acquire_store_lock(&self.root, false)? else {
            return Ok(Vec::new());
        };
        let snap_dir = self.snapshots_dir();
        let Ok(entries) = fs::read_dir(&snap_dir) else {
            return Ok(Vec::new());
        };
        let mut backups: Vec<String> = entries
            .flatten()
            .filter(|e| e.path().is_dir())
            .filter_map(|e| {
                let name = e.file_name().to_str()?.to_string();
                if !name.starts_with("backup_") {
                    return None;
                }
                if verify_backup_dir(&e.path()).is_ok() {
                    Some(name)
                } else {
                    None
                }
            })
            .collect();
        backups.sort();
        backups.reverse();
        Ok(backups)
    }

    /// Restore a previously saved `backup_*` snapshot only after verifying its completeness
    /// and checksums via `backup_manifest.json`.
    pub fn restore_backup(&self, backup_name: &str) -> Result<StoreSnapshot, ModelError> {
        let name = backup_name.trim();
        if !name.starts_with("backup_") || name.contains('/') || name.contains("..") {
            return Err(ModelError::Invalid(format!(
                "invalid backup identifier '{backup_name}'"
            )));
        }
        self.ensure_dir()?;
        let _lock = acquire_store_lock(&self.root, true)?;
        self.recover_interrupted_tx_locked()?;
        let dir = self.snapshots_dir().join(name);
        if !dir.is_dir() {
            return Err(ModelError::Invalid(format!("backup '{name}' not found")));
        }
        let manifest = verify_backup_dir(&dir)?;
        let snap = load_snapshot_from_dir(&dir)?;
        self.save_snapshot_locked(&snap)?;
        // Also remove any top-level files that did not exist when the backup was taken?
        // Note: `save_snapshot_locked` keeps all 6 canonical files consistent with `snap` (and `current` pointer),
        // while `verify_backup_dir` guarantees no file that existed in the backup is missing or corrupted.
        let _ = manifest;
        Ok(snap)
    }

    fn protected_snapshot_names(&self) -> Vec<String> {
        let snap_dir = self.snapshots_dir();
        let mut keep = Vec::new();
        for ptr in ["current", "last_good"] {
            if let Ok(s) = fs::read_to_string(snap_dir.join(ptr)) {
                let t = s.trim();
                if !t.is_empty() {
                    keep.push(t.to_string());
                }
            }
        }
        if let Ok(raw) = fs::read_to_string(snap_dir.join("tx_pending")) {
            let trimmed = raw.trim();
            if let Ok(m) = serde_json::from_str::<TxManifest>(trimmed) {
                if !m.target_ver.is_empty() {
                    keep.push(m.target_ver);
                }
                if !m.prev_dir.is_empty() {
                    keep.push(m.prev_dir);
                }
            } else if !trimmed.is_empty() {
                keep.push(trimmed.to_string());
            }
        }
        keep
    }

    fn prune_old_snapshots_locked(&self, keep_current: &str) {
        let snap_dir = self.snapshots_dir();
        let mut protected = self.protected_snapshot_names();
        protected.push(keep_current.to_string());
        let Ok(entries) = fs::read_dir(&snap_dir) else {
            return;
        };
        for entry in entries.flatten() {
            let Some(name) = entry.file_name().to_str().map(str::to_string) else {
                continue;
            };
            if name.starts_with("v_") && !protected.iter().any(|p| p == &name) {
                let _ = fs::remove_dir_all(entry.path());
            }
        }
    }

    fn prune_old_backups_locked(&self, max_keep: usize) {
        let snap_dir = self.snapshots_dir();
        let protected = self.protected_snapshot_names();
        let Ok(entries) = fs::read_dir(&snap_dir) else {
            return;
        };
        let mut backups: Vec<(std::time::SystemTime, String, PathBuf)> = entries
            .flatten()
            .filter(|e| e.path().is_dir())
            .filter_map(|e| {
                let name = e.file_name().to_str()?.to_string();
                if !name.starts_with("backup_") {
                    return None;
                }
                let mtime = e
                    .metadata()
                    .ok()
                    .and_then(|m| m.modified().ok())
                    .unwrap_or(std::time::SystemTime::UNIX_EPOCH);
                Some((mtime, name, e.path()))
            })
            .collect();
        // Sort newest first by (mtime, name)
        backups.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));
        for (_, name, path) in backups.into_iter().skip(max_keep) {
            if !protected.iter().any(|p| p == &name) {
                let _ = fs::remove_dir_all(path);
            }
        }
    }

    pub fn load_config(&self) -> Result<GlobalConfig, ModelError> {
        let Some(_lock) = acquire_store_lock(&self.root, false)? else {
            return Ok(GlobalConfig::with_defaults());
        };
        self.recover_interrupted_tx_locked()?;
        load_config_file(&self.root.join("config.toml"))
    }

    pub fn load_config_with_rev(&self) -> Result<(GlobalConfig, String), ModelError> {
        let Some(_lock) = acquire_store_lock(&self.root, false)? else {
            let cfg = GlobalConfig::with_defaults();
            let rev = content_revision_hex(toml::to_string_pretty(&cfg)?.as_bytes());
            return Ok((cfg, rev));
        };
        self.recover_interrupted_tx_locked()?;
        let path = self.root.join("config.toml");
        let cfg = load_config_file(&path)?;
        let rev = match fs::read(&path) {
            Ok(bytes) => content_revision_hex(&bytes),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                content_revision_hex(toml::to_string_pretty(&cfg)?.as_bytes())
            }
            Err(e) => return Err(ModelError::Io(e)),
        };
        Ok((cfg, rev))
    }

    pub fn save_config(&self, cfg: &GlobalConfig) -> Result<(), ModelError> {
        self.save_config_checked(cfg, None).map(|_| ())
    }

    /// Save `config.toml` atomically, optionally enforcing optimistic concurrency against `expected_rev`.
    /// Returns the new revision hex string on success, or `ModelError::Invalid("conflict: ...")` on mismatch.
    pub fn save_config_checked(
        &self,
        cfg: &GlobalConfig,
        expected_rev: Option<&str>,
    ) -> Result<String, ModelError> {
        self.ensure_dir()?;
        let _lock = acquire_store_lock(&self.root, true)?;
        self.recover_interrupted_tx_locked()?;
        let path = self.root.join("config.toml");
        if let Some(exp) = expected_rev {
            let cur_rev = match fs::read(&path) {
                Ok(bytes) => content_revision_hex(&bytes),
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    let def = GlobalConfig::with_defaults();
                    content_revision_hex(toml::to_string_pretty(&def)?.as_bytes())
                }
                Err(e) => return Err(ModelError::Io(e)),
            };
            if cur_rev != exp {
                return Err(ModelError::Invalid(
                    "conflict: configuration was modified by another page or process; please refresh and retry"
                        .into(),
                ));
            }
        }
        let text = toml::to_string_pretty(cfg)?;
        let bytes = text.as_bytes();
        write_atomic(&path, bytes)?;
        Ok(content_revision_hex(bytes))
    }

    pub fn load_nodes(&self) -> Result<Vec<Node>, ModelError> {
        let Some(_lock) = acquire_store_lock(&self.root, false)? else {
            return Ok(Vec::new());
        };
        self.recover_interrupted_tx_locked()?;
        read_json_strict_or_missing(&self.root.join("nodes.json"))
    }

    pub fn save_nodes(&self, nodes: &[Node]) -> Result<(), ModelError> {
        self.ensure_dir()?;
        let _lock = acquire_store_lock(&self.root, true)?;
        self.recover_interrupted_tx_locked()?;
        let target = self.root.join("nodes.json");
        backup_if_valid_json::<Vec<Node>>(&target);
        write_json_atomic(&target, nodes)
    }

    pub fn load_shunt_rules(&self) -> Result<Vec<ShuntRule>, ModelError> {
        let Some(_lock) = acquire_store_lock(&self.root, false)? else {
            return Ok(Vec::new());
        };
        self.recover_interrupted_tx_locked()?;
        read_json_strict_or_missing(&self.root.join("shunt_rules.json"))
    }

    pub fn save_shunt_rules(&self, rules: &[ShuntRule]) -> Result<(), ModelError> {
        self.ensure_dir()?;
        let _lock = acquire_store_lock(&self.root, true)?;
        self.recover_interrupted_tx_locked()?;
        write_json_atomic(&self.root.join("shunt_rules.json"), rules)
    }

    pub fn load_acls(&self) -> Result<Vec<AclRule>, ModelError> {
        let Some(_lock) = acquire_store_lock(&self.root, false)? else {
            return Ok(Vec::new());
        };
        self.recover_interrupted_tx_locked()?;
        read_json_strict_or_missing(&self.root.join("acls.json"))
    }

    pub fn save_acls(&self, acls: &[AclRule]) -> Result<(), ModelError> {
        self.ensure_dir()?;
        let _lock = acquire_store_lock(&self.root, true)?;
        self.recover_interrupted_tx_locked()?;
        write_json_atomic(&self.root.join("acls.json"), acls)
    }

    pub fn load_socks(&self) -> Result<Vec<SocksService>, ModelError> {
        let Some(_lock) = acquire_store_lock(&self.root, false)? else {
            return Ok(Vec::new());
        };
        self.recover_interrupted_tx_locked()?;
        read_json_strict_or_missing(&self.root.join("socks.json"))
    }

    pub fn save_socks(&self, socks: &[SocksService]) -> Result<(), ModelError> {
        self.ensure_dir()?;
        let _lock = acquire_store_lock(&self.root, true)?;
        self.recover_interrupted_tx_locked()?;
        write_json_atomic(&self.root.join("socks.json"), socks)
    }

    pub fn load_subscriptions(&self) -> Result<Vec<Subscription>, ModelError> {
        let Some(_lock) = acquire_store_lock(&self.root, false)? else {
            return Ok(Vec::new());
        };
        self.recover_interrupted_tx_locked()?;
        read_json_strict_or_missing(&self.root.join("subscriptions.json"))
    }

    pub fn save_subscriptions(&self, subs: &[Subscription]) -> Result<(), ModelError> {
        self.ensure_dir()?;
        let _lock = acquire_store_lock(&self.root, true)?;
        self.recover_interrupted_tx_locked()?;
        write_json_atomic(&self.root.join("subscriptions.json"), subs)
    }
}

fn rollback_from_manifest(
    root: &Path,
    snap_dir: &Path,
    manifest: &TxManifest,
) -> Result<(), ModelError> {
    if manifest.files.len() != SNAPSHOT_FILES.len() {
        return Err(ModelError::Invalid(format!(
            "transaction manifest file count mismatch (expected {}, got {})",
            SNAPSHOT_FILES.len(),
            manifest.files.len()
        )));
    }
    let prev_dir = snap_dir.join(&manifest.prev_dir);

    // Phase 1: Verify every previously-existing backup file exists and matches length + checksum
    let mut verified_bytes: Vec<(&str, Option<Vec<u8>>)> = Vec::with_capacity(manifest.files.len());
    for rec in &manifest.files {
        if !SNAPSHOT_FILES.contains(&rec.name.as_str()) {
            return Err(ModelError::Invalid(format!(
                "unexpected file '{}' in transaction manifest",
                rec.name
            )));
        }
        if rec.existed_before {
            let bak_path = prev_dir.join(&rec.name);
            let bytes = fs::read(&bak_path).map_err(|e| {
                ModelError::Invalid(format!(
                    "rollback backup '{}' missing or unreadable: {e}",
                    bak_path.display()
                ))
            })?;
            if bytes.len() as u64 != rec.prev_len || fnv1a_64(&bytes) != rec.prev_fnv64 {
                return Err(ModelError::Invalid(format!(
                    "rollback backup '{}' failed integrity check",
                    bak_path.display()
                )));
            }
            verified_bytes.push((rec.name.as_str(), Some(bytes)));
        } else {
            verified_bytes.push((rec.name.as_str(), None));
        }
    }

    // Phase 2: Restore existing files and remove files that did not exist before the transaction
    for (name, bytes_opt) in verified_bytes {
        let dest = root.join(name);
        match bytes_opt {
            Some(bytes) => {
                write_atomic(&dest, &bytes)?;
            }
            None => match fs::remove_file(&dest) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(ModelError::Io(e)),
            },
        }
    }
    Ok(())
}

fn snapshot_dir_matches(dir: &Path, items: &[(&str, Vec<u8>); 6]) -> bool {
    for (name, expected) in items {
        match fs::read(dir.join(name)) {
            Ok(actual) if actual == *expected => {}
            _ => return false,
        }
    }
    true
}

fn load_snapshot_from_dir(dir: &Path) -> Result<StoreSnapshot, ModelError> {
    Ok(StoreSnapshot {
        config: load_config_file(&dir.join("config.toml"))?,
        nodes: read_json_strict_or_missing(&dir.join("nodes.json"))?,
        shunt_rules: read_json_strict_or_missing(&dir.join("shunt_rules.json"))?,
        acls: read_json_strict_or_missing(&dir.join("acls.json"))?,
        socks: read_json_strict_or_missing(&dir.join("socks.json"))?,
        subscriptions: read_json_strict_or_missing(&dir.join("subscriptions.json"))?,
    })
}

fn encode_snapshot_files(snap: &StoreSnapshot) -> Result<[(&'static str, Vec<u8>); 6], ModelError> {
    Ok([
        ("config.toml", toml::to_string_pretty(&snap.config)?.into_bytes()),
        ("nodes.json", encode_json_pretty(&snap.nodes)?),
        ("shunt_rules.json", encode_json_pretty(&snap.shunt_rules)?),
        ("acls.json", encode_json_pretty(&snap.acls)?),
        ("socks.json", encode_json_pretty(&snap.socks)?),
        ("subscriptions.json", encode_json_pretty(&snap.subscriptions)?),
    ])
}

fn write_snapshot_dir(dir: &Path, items: &[(&str, Vec<u8>); 6]) -> Result<(), ModelError> {
    fs::create_dir_all(dir)?;
    for (name, bytes) in items {
        if let Err(e) = write_and_sync_file(&dir.join(name), bytes) {
            let _ = fs::remove_dir_all(dir);
            return Err(e);
        }
    }
    sync_dir_path(dir)?;
    Ok(())
}

fn load_config_file(path: &Path) -> Result<GlobalConfig, ModelError> {
    match fs::read_to_string(path) {
        Ok(text) => {
            if text.trim().is_empty() {
                return Err(ModelError::Invalid(format!(
                    "{} is empty or whitespace-only (corrupted/truncated); check backup before overwriting",
                    path.display()
                )));
            }
            Ok(toml::from_str(&text)?)
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(GlobalConfig::with_defaults()),
        Err(e) => Err(ModelError::Io(e)),
    }
}

/// Strictly distinguish first-time initialization (`NotFound`) and valid empty JSON (`[]`)
/// from truncated 0-byte or whitespace-only files (which return `Err` to protect against data loss).
fn read_json_strict_or_missing<T: DeserializeOwned + Default>(path: &Path) -> Result<T, ModelError> {
    let text = match fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(T::default()),
        Err(e) => return Err(ModelError::Io(e)),
    };
    if text.trim().is_empty() {
        return Err(ModelError::Invalid(format!(
            "{} is empty or whitespace-only (corrupted/truncated); refusing to treat as empty list",
            path.display()
        )));
    }
    Ok(serde_json::from_str(&text)?)
}

fn encode_json_pretty<T: Serialize + ?Sized>(value: &T) -> Result<Vec<u8>, ModelError> {
    let mut bytes = serde_json::to_vec_pretty(value)?;
    bytes.push(b'\n');
    Ok(bytes)
}

fn write_json_atomic<T: Serialize + ?Sized>(path: &Path, value: &T) -> Result<(), ModelError> {
    let bytes = encode_json_pretty(value)?;
    write_atomic(path, &bytes)
}

fn backup_if_valid_json<T: DeserializeOwned>(path: &Path) {
    let Ok(bytes) = fs::read(path) else {
        return;
    };
    if bytes.is_empty() {
        return;
    }
    if serde_json::from_slice::<T>(&bytes).is_ok() {
        let bak = PathBuf::from(format!("{}.bak", path.display()));
        let _ = write_atomic(&bak, &bytes);
    }
}

fn write_and_sync_file(tmp: &Path, content: &[u8]) -> Result<(), ModelError> {
    let mut f = File::create(tmp)?;
    f.write_all(content)?;
    f.sync_all()?;
    Ok(())
}

fn verify_backup_dir(dir: &Path) -> Result<BackupManifest, ModelError> {
    let manifest_path = dir.join(BACKUP_MANIFEST_FILE);
    let raw = fs::read(&manifest_path).map_err(|e| {
        ModelError::Invalid(format!(
            "backup '{}' is incomplete (missing {}): {e}",
            dir.display(),
            BACKUP_MANIFEST_FILE
        ))
    })?;
    let manifest: BackupManifest = serde_json::from_slice(&raw).map_err(|e| {
        ModelError::Invalid(format!(
            "backup '{}' has invalid manifest: {e}",
            dir.display()
        ))
    })?;
    if manifest.files.len() != SNAPSHOT_FILES.len() {
        return Err(ModelError::Invalid(format!(
            "backup '{}' manifest file count mismatch",
            dir.display()
        )));
    }
    let mut seen_names = std::collections::HashSet::with_capacity(SNAPSHOT_FILES.len());
    for rec in &manifest.files {
        if !SNAPSHOT_FILES.contains(&rec.name.as_str()) {
            return Err(ModelError::Invalid(format!(
                "backup '{}' manifest contains unexpected file '{}'",
                dir.display(),
                rec.name
            )));
        }
        if !seen_names.insert(rec.name.as_str()) {
            return Err(ModelError::Invalid(format!(
                "backup '{}' manifest has duplicate entry for '{}'",
                dir.display(),
                rec.name
            )));
        }
        let fp = dir.join(&rec.name);
        if rec.existed_before {
            let bytes = fs::read(&fp).map_err(|e| {
                ModelError::Invalid(format!(
                    "backup '{}' missing required file '{}': {e}",
                    dir.display(),
                    rec.name
                ))
            })?;
            if bytes.len() as u64 != rec.prev_len || fnv1a_64(&bytes) != rec.prev_fnv64 {
                return Err(ModelError::Invalid(format!(
                    "backup '{}' file '{}' failed integrity checksum",
                    dir.display(),
                    rec.name
                )));
            }
        } else if fp.exists() {
            return Err(ModelError::Invalid(format!(
                "backup '{}' contains unexpected file '{}' marked absent in manifest",
                dir.display(),
                rec.name
            )));
        }
    }
    if seen_names.len() != SNAPSHOT_FILES.len() {
        return Err(ModelError::Invalid(format!(
            "backup '{}' manifest does not cover all required snapshot files",
            dir.display()
        )));
    }
    Ok(manifest)
}

fn sync_dir_path(dir: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        if !dir.as_os_str().is_empty() {
            let f = File::open(dir)?;
            if let Err(e) = f.sync_all() {
                // Ignore only EINVAL on filesystems that explicitly do not support dir fsync;
                // propagate real I/O errors (EIO, ENOSPC, EROFS, etc.).
                if e.raw_os_error() != Some(22) {
                    return Err(e);
                }
            }
        }
    }
    #[cfg(not(unix))]
    let _ = dir;
    Ok(())
}

fn sync_parent_dir(path: &Path) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        sync_dir_path(parent)?;
    }
    Ok(())
}

pub fn write_atomic(path: &Path, content: &[u8]) -> Result<(), ModelError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("config");
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = path.with_file_name(format!(".{file_name}.tmp.{}.{seq}", std::process::id()));
    if let Err(e) = write_and_sync_file(&tmp, content) {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(ModelError::Io(e));
    }
    sync_parent_dir(path)?;
    Ok(())
}
