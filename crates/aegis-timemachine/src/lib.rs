//! Lightweight SHA-256 Content-Addressed Working-Tree Snapshot & 1-Second Rollback Vault (`aegis-timemachine`).
//!
//! Security & Reliability Invariants:
//! - 100% offline, zero network sockets, zero external process spawns.
//! - Stores blobs (`blobs/<sha256[0..2]>/<sha256>`) and manifests (`snapshots/<id>.json`)
//!   outside the target workspace (`%LOCALAPPDATA%\AegisDock\timemachine\<repo-hash>\` by default).
//! - Hard Denylist credential/secret/cookie files are rejected by filename BEFORE `File::open`,
//!   guaranteeing 0 bytes read or duplicated.
//! - Model weight files (`.gguf`, `.safetensors`, `.onnx`, `.pt`, `.pth`, `.tflite`, `.task`) and
//!   heavy build/VCS directories (`.git`, `node_modules`, `target`, `dist`, `.venv`, `__pycache__`)
//!   are always excluded.
//! - Single file cap (`8 MiB`) and per-snapshot total cap (`64 MiB`) prevent disk bloat.
//! - Symlinks and Windows NTFS junctions (`FILE_ATTRIBUTE_REPARSE_POINT`) are never followed or overwritten.
//! - Path traversal (`..`, absolute paths, drive prefixes, NUL, NTFS ADS `:`) fails closed with 0 external writes.
//! - Real restores automatically capture a `pre-restore-safety` snapshot before atomic same-directory temp replacement.

#![warn(missing_docs)]

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

/// Maximum single file size (8 MiB) eligible for TimeMachine snapshots.
pub const MAX_FILE_BYTES: u64 = 8 * 1024 * 1024;

/// Maximum cumulative captured bytes (64 MiB) per snapshot.
pub const MAX_SNAPSHOT_BYTES: u64 = 64 * 1024 * 1024;

/// Default maximum number of snapshots retained before pruning oldest entries and orphan blobs.
pub const DEFAULT_MAX_SNAPSHOTS: usize = 20;

/// Directories always excluded from collection, diffing, and restore deletion.
const EXCLUDED_DIRS: [&str; 6] = [
    ".git",
    "node_modules",
    "target",
    "dist",
    ".venv",
    "__pycache__",
];

/// Model weight extensions excluded from working-tree snapshots.
const MODEL_WEIGHT_EXTS: [&str; 7] = [
    "gguf",
    "safetensors",
    "onnx",
    "pt",
    "pth",
    "tflite",
    "task",
];

#[cfg(windows)]
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;

static SEQ_COUNTER: AtomicU64 = AtomicU64::new(1);

#[cfg(test)]
thread_local! {
    static TEST_FILE_OPEN_LOG: std::cell::RefCell<Vec<PathBuf>> = const { std::cell::RefCell::new(Vec::new()) };
}

fn open_readonly_tracked(path: &Path) -> io::Result<File> {
    #[cfg(test)]
    TEST_FILE_OPEN_LOG.with(|log| log.borrow_mut().push(path.to_path_buf()));
    File::open(path)
}

/// Errors returned by `aegis-timemachine` operations.
#[derive(Debug)]
pub enum TimeMachineError {
    /// Filesystem I/O failure.
    Io(io::Error),
    /// Invalid or corrupted snapshot JSON manifest.
    Json(String),
    /// Target workspace directory is missing or invalid.
    InvalidWorkspace(String),
    /// Requested snapshot ID was not found or has invalid syntax.
    SnapshotNotFound(String),
    /// Path traversal, reparse point, denylist, or unsafe path rejected fail-closed.
    UnsafePath(String),
    /// Referenced CAS blob is missing or failed SHA-256 verification.
    CorruptBlob(String),
}

impl fmt::Display for TimeMachineError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(err) => write!(f, "I/O error: {err}"),
            Self::Json(msg) => write!(f, "invalid snapshot JSON: {msg}"),
            Self::InvalidWorkspace(msg) => write!(f, "invalid workspace: {msg}"),
            Self::SnapshotNotFound(id) => write!(f, "snapshot not found: {id}"),
            Self::UnsafePath(msg) => write!(f, "unsafe path rejected: {msg}"),
            Self::CorruptBlob(msg) => write!(f, "corrupt or missing blob: {msg}"),
        }
    }
}

impl std::error::Error for TimeMachineError {}

impl From<io::Error> for TimeMachineError {
    fn from(value: io::Error) -> Self {
        Self::Io(value)
    }
}

/// Per-file SHA-256 digest and byte size entry inside a snapshot manifest.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FileDigestEntry {
    /// Lowercase hex-encoded SHA-256 digest of file contents.
    pub sha256: String,
    /// File length in bytes.
    pub size: u64,
}

/// Full snapshot record returned by `create_snapshot` and persisted to disk.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TimeMachineSnapshot {
    /// Unique snapshot identifier.
    pub id: String,
    /// Human-readable label supplied at creation time.
    pub label: String,
    /// Creation time in whole seconds since Unix epoch.
    pub timestamp_secs: u64,
    /// Creation time in milliseconds since Unix epoch for deterministic sorting.
    pub timestamp_ms: u64,
    /// Number of regular files captured.
    pub file_count: usize,
    /// Total captured bytes across all manifest files.
    pub total_bytes: u64,
    /// Sorted map of normalized relative path -> SHA-256 & byte length.
    pub files: BTreeMap<String, FileDigestEntry>,
    /// Files skipped due to Hard Denylist secret/credential filename match.
    pub skipped_denylist: usize,
    /// Files skipped due to model weight extension exclusion.
    pub skipped_model_weights: usize,
    /// Files skipped due to exceeding `MAX_FILE_BYTES` (8 MiB).
    pub skipped_oversized: usize,
    /// Files skipped due to exceeding `MAX_SNAPSHOT_BYTES` (64 MiB) cumulative budget.
    pub skipped_budget: usize,
    /// Entries skipped because they were symlinks or NTFS reparse points.
    pub skipped_reparse: usize,
    /// Number of oldest snapshots pruned during retention GC.
    pub pruned_snapshots: usize,
    /// Number of unreferenced orphan blobs deleted during retention GC.
    pub pruned_blobs: usize,
    /// `true` when created automatically as `pre-restore-safety` right before a restore.
    pub pre_restore: bool,
}

/// Compact snapshot summary returned by `list_snapshots`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TimeMachineSummary {
    /// Unique snapshot identifier.
    pub id: String,
    /// Human-readable label.
    pub label: String,
    /// Creation time in whole seconds since Unix epoch.
    pub timestamp_secs: u64,
    /// Creation time in milliseconds since Unix epoch.
    pub timestamp_ms: u64,
    /// Number of captured files.
    pub file_count: usize,
    /// Total captured bytes.
    pub total_bytes: u64,
    /// Files skipped due to Hard Denylist.
    pub skipped_denylist: usize,
    /// Files skipped due to model weight extension.
    pub skipped_model_weights: usize,
    /// Files skipped due to single-file size cap.
    pub skipped_oversized: usize,
    /// Files skipped due to snapshot total cap.
    pub skipped_budget: usize,
    /// Entries skipped due to symlink / NTFS junction.
    pub skipped_reparse: usize,
    /// `true` when created automatically before a restore.
    pub pre_restore: bool,
}

impl From<&TimeMachineSnapshot> for TimeMachineSummary {
    fn from(s: &TimeMachineSnapshot) -> Self {
        Self {
            id: s.id.clone(),
            label: s.label.clone(),
            timestamp_secs: s.timestamp_secs,
            timestamp_ms: s.timestamp_ms,
            file_count: s.file_count,
            total_bytes: s.total_bytes,
            skipped_denylist: s.skipped_denylist,
            skipped_model_weights: s.skipped_model_weights,
            skipped_oversized: s.skipped_oversized,
            skipped_budget: s.skipped_budget,
            skipped_reparse: s.skipped_reparse,
            pre_restore: s.pre_restore,
        }
    }
}

/// One changed, deleted, or added file entry in `TimeMachineDiff`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DiffEntry {
    /// Normalized forward-slash relative path.
    pub path: String,
    /// Byte size in the snapshot (0 for `added`).
    pub old_bytes: u64,
    /// Byte size in the current working tree (0 for `deleted`).
    pub new_bytes: u64,
    /// Signed byte delta (`new_bytes - old_bytes`).
    pub delta_bytes: i64,
}

/// Working-tree diff relative to a stored snapshot.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TimeMachineDiff {
    /// Snapshot ID compared against.
    pub snapshot_id: String,
    /// Files present in both snapshot and working tree with different SHA-256 content.
    pub modified: Vec<DiffEntry>,
    /// Files present in snapshot but missing from current working tree.
    pub deleted: Vec<DiffEntry>,
    /// Files present in current working tree but absent from snapshot.
    pub added: Vec<DiffEntry>,
}

/// Outcome returned by `restore_snapshot`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RestoreReport {
    /// Snapshot ID restored from.
    pub snapshot_id: String,
    /// Whether this invocation was a non-mutating dry run.
    pub dry_run: bool,
    /// Whether selective path restoration (`optional_rel_paths`) was used.
    pub selective: bool,
    /// Number of files written/restored (or planned in dry run).
    pub restored_files: usize,
    /// Number of extra files removed (only during full restore).
    pub removed_files: usize,
    /// Number of files already matching target SHA-256 digest.
    pub unchanged_files: usize,
    /// Number of entries skipped because target was a symlink/junction.
    pub skipped_reparse: usize,
    /// Automatic `pre-restore-safety` snapshot created immediately before modifying files.
    pub pre_restore_snapshot: Option<TimeMachineSummary>,
}

/// Compute the default per-repository TimeMachine store directory:
/// `%LOCALAPPDATA%\AegisDock\timemachine\<repo-hash>\`.
pub fn default_store_dir(repo_path: &Path) -> PathBuf {
    let base = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    let canonical = fs::canonicalize(repo_path).unwrap_or_else(|_| repo_path.to_path_buf());
    let mut hasher = Sha256::new();
    hasher.update(canonical.to_string_lossy().as_bytes());
    let digest = hex_lower(&hasher.finalize());
    base.join("AegisDock")
        .join("timemachine")
        .join(&digest[..16])
}

/// Return `true` if `path` matches the Hard Denylist for credentials, keys, or browser secrets.
/// Checked strictly by filename BEFORE any file open or read.
pub fn is_hard_denylisted(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    let lower = name.to_ascii_lowercase();
    if lower == ".env" || lower.starts_with(".env.") {
        return true;
    }
    if lower.starts_with("id_rsa")
        || lower.starts_with("id_ed25519")
        || lower.starts_with("id_ecdsa")
        || lower.starts_with("id_dsa")
        || lower.starts_with("cookies.sqlite")
    {
        return true;
    }
    if matches!(
        lower.as_str(),
        "auth.json"
            | ".credentials.json"
            | "oauth_creds.json"
            | "cookies"
            | "login data"
            | "key4.db"
    ) {
        return true;
    }
    matches!(
        Path::new(&lower).extension().and_then(|e| e.to_str()),
        Some("pem" | "key")
    )
}

/// Return `true` if `path` has an excluded ML model weight extension.
pub fn is_model_weight(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|ext| {
            let lower = ext.to_ascii_lowercase();
            MODEL_WEIGHT_EXTS.contains(&lower.as_str())
        })
}

/// Return `true` if a directory name is always excluded.
pub fn is_excluded_dir_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    EXCLUDED_DIRS.contains(&lower.as_str())
}

/// Return `true` if `path` is a symlink or Windows NTFS reparse point / junction.
pub fn is_reparse_or_symlink(path: &Path) -> bool {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return false;
    };
    if meta.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return true;
        }
    }
    false
}

/// Validate a relative snapshot path fail-closed against traversal, drive prefixes,
/// NUL bytes, Windows ADS (`:`), excluded directories, and Hard Denylist filenames.
pub fn validate_rel_path(raw: &str) -> Result<String, TimeMachineError> {
    if raw.is_empty() || raw.contains('\0') || raw.contains(':') {
        return Err(TimeMachineError::UnsafePath(raw.to_owned()));
    }
    if raw.starts_with('/') || raw.starts_with('\\') {
        return Err(TimeMachineError::UnsafePath(raw.to_owned()));
    }
    let normalized = raw.replace('\\', "/");
    let mut clean_parts: Vec<&str> = Vec::new();
    for seg in normalized.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(TimeMachineError::UnsafePath(raw.to_owned()));
        }
        if is_excluded_dir_name(seg) {
            return Err(TimeMachineError::UnsafePath(raw.to_owned()));
        }
        clean_parts.push(seg);
    }
    let joined = clean_parts.join("/");
    let p = Path::new(&joined);
    for comp in p.components() {
        if !matches!(comp, Component::Normal(_)) {
            return Err(TimeMachineError::UnsafePath(raw.to_owned()));
        }
    }
    if is_hard_denylisted(p) {
        return Err(TimeMachineError::UnsafePath(raw.to_owned()));
    }
    Ok(joined)
}

fn validate_snapshot_id(id: &str) -> Result<(), TimeMachineError> {
    if id.is_empty()
        || id.len() > 128
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(TimeMachineError::SnapshotNotFound(id.to_owned()));
    }
    Ok(())
}

fn resolve_store(repo_path: &Path, store_override: Option<&Path>) -> PathBuf {
    store_override
        .map(Path::to_path_buf)
        .unwrap_or_else(|| default_store_dir(repo_path))
}

fn blobs_dir(store: &Path) -> PathBuf {
    store.join("blobs")
}

fn snapshots_dir(store: &Path) -> PathBuf {
    store.join("snapshots")
}

fn blob_path(store: &Path, sha256: &str) -> Result<PathBuf, TimeMachineError> {
    if sha256.len() != 64 || !sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(TimeMachineError::CorruptBlob(format!(
            "invalid sha256 digest: {sha256}"
        )));
    }
    Ok(blobs_dir(store).join(&sha256[..2]).join(sha256))
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn now_secs_and_ms() -> (u64, u64) {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    (dur.as_secs(), dur.as_millis() as u64)
}

fn generate_snapshot_id(timestamp_ms: u64, pre_restore: bool) -> String {
    let seq = SEQ_COUNTER.fetch_add(1, Ordering::Relaxed);
    let prefix = if pre_restore { "pre" } else { "tm" };
    format!("{prefix}-{timestamp_ms}-{}-{seq:04}", std::process::id())
}

fn atomic_write_bytes(dest: &Path, data: &[u8]) -> io::Result<()> {
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent)?;
    }
    let seq = SEQ_COUNTER.fetch_add(1, Ordering::Relaxed);
    let file_name = dest
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("blob");
    let tmp_name = format!(".{file_name}.aegis-tm-{}-{seq}.tmp", std::process::id());
    let tmp_path = dest.with_file_name(tmp_name);
    {
        let mut f = File::create(&tmp_path)?;
        f.write_all(data)?;
        f.sync_all()?;
    }
    // Atomic replace within the same directory (on Windows, remove existing regular file if rename collides).
    match fs::rename(&tmp_path, dest) {
        Ok(()) => Ok(()),
        Err(_first_err) => {
            if dest.exists() {
                if is_reparse_or_symlink(dest) {
                    let _ = fs::remove_file(&tmp_path);
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "refusing to overwrite reparse point or symlink",
                    ));
                }
                fs::remove_file(dest)?;
            }
            if let Err(err) = fs::rename(&tmp_path, dest) {
                let _ = fs::remove_file(&tmp_path);
                return Err(err);
            }
            Ok(())
        }
    }
}

fn verify_workspace_dir(repo_path: &Path) -> Result<PathBuf, TimeMachineError> {
    if !repo_path.exists() {
        return Err(TimeMachineError::InvalidWorkspace(
            "workspace path does not exist".into(),
        ));
    }
    if is_reparse_or_symlink(repo_path) {
        return Err(TimeMachineError::UnsafePath(
            "workspace root is a symlink or NTFS junction".into(),
        ));
    }
    if !repo_path.is_dir() {
        return Err(TimeMachineError::InvalidWorkspace(
            "workspace path is not a directory".into(),
        ));
    }
    Ok(repo_path.to_path_buf())
}

#[derive(Default)]
struct WalkStats {
    skipped_denylist: usize,
    skipped_model_weights: usize,
    skipped_oversized: usize,
    skipped_budget: usize,
    skipped_reparse: usize,
}

fn collect_workspace_files(
    dir: &Path,
    rel_prefix: &str,
    stats: &mut WalkStats,
    out: &mut Vec<(String, PathBuf, u64)>,
) -> Result<(), TimeMachineError> {
    let entries = fs::read_dir(dir)?;
    let mut children: Vec<PathBuf> = Vec::new();
    for entry in entries.flatten() {
        children.push(entry.path());
    }
    children.sort();

    for path in children {
        let Some(name_os) = path.file_name() else {
            continue;
        };
        let Some(name) = name_os.to_str() else {
            continue;
        };

        // 1. Filename Hard Denylist gate BEFORE touching symlink_metadata or File::open!
        if is_hard_denylisted(&path) {
            stats.skipped_denylist = stats.skipped_denylist.saturating_add(1);
            continue;
        }
        if is_excluded_dir_name(name) {
            continue;
        }
        if is_reparse_or_symlink(&path) {
            stats.skipped_reparse = stats.skipped_reparse.saturating_add(1);
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        let rel = if rel_prefix.is_empty() {
            name.to_owned()
        } else {
            format!("{rel_prefix}/{name}")
        };
        if meta.is_dir() {
            collect_workspace_files(&path, &rel, stats, out)?;
        } else if meta.is_file() {
            if is_model_weight(&path) {
                stats.skipped_model_weights = stats.skipped_model_weights.saturating_add(1);
                continue;
            }
            if meta.len() > MAX_FILE_BYTES {
                stats.skipped_oversized = stats.skipped_oversized.saturating_add(1);
                continue;
            }
            if validate_rel_path(&rel).is_ok() {
                out.push((rel, path, meta.len()));
            }
        }
    }
    Ok(())
}

fn read_and_hash_file(path: &Path) -> Result<(Vec<u8>, String), TimeMachineError> {
    // Double-check denylist and reparse right before opening.
    if is_hard_denylisted(path) || is_reparse_or_symlink(path) {
        return Err(TimeMachineError::UnsafePath(
            "refused to read denylisted or reparse path".into(),
        ));
    }
    let file = open_readonly_tracked(path)?;
    let mut buf = Vec::new();
    file.take(MAX_FILE_BYTES.saturating_add(1))
        .read_to_end(&mut buf)?;
    if (buf.len() as u64) > MAX_FILE_BYTES {
        return Err(TimeMachineError::UnsafePath("file grew past 8 MiB cap".into()));
    }
    let mut hasher = Sha256::new();
    hasher.update(&buf);
    Ok((buf, hex_lower(&hasher.finalize())))
}

fn create_snapshot_internal(
    repo_path: &Path,
    store_override: Option<&Path>,
    label: &str,
    max_snapshots: Option<usize>,
    pre_restore: bool,
) -> Result<TimeMachineSnapshot, TimeMachineError> {
    let root = verify_workspace_dir(repo_path)?;
    let store = resolve_store(&root, store_override);
    fs::create_dir_all(blobs_dir(&store))?;
    fs::create_dir_all(snapshots_dir(&store))?;

    let mut stats = WalkStats::default();
    let mut candidates: Vec<(String, PathBuf, u64)> = Vec::new();
    collect_workspace_files(&root, "", &mut stats, &mut candidates)?;

    let mut files: BTreeMap<String, FileDigestEntry> = BTreeMap::new();
    let mut total_bytes = 0u64;

    for (rel, full_path, approx_len) in candidates {
        if total_bytes.saturating_add(approx_len) > MAX_SNAPSHOT_BYTES {
            stats.skipped_budget = stats.skipped_budget.saturating_add(1);
            continue;
        }
        let (bytes, sha256) = match read_and_hash_file(&full_path) {
            Ok(pair) => pair,
            Err(TimeMachineError::UnsafePath(_)) => {
                stats.skipped_oversized = stats.skipped_oversized.saturating_add(1);
                continue;
            }
            Err(err) => return Err(err),
        };
        let actual_len = bytes.len() as u64;
        if total_bytes.saturating_add(actual_len) > MAX_SNAPSHOT_BYTES {
            stats.skipped_budget = stats.skipped_budget.saturating_add(1);
            continue;
        }
        let bp = blob_path(&store, &sha256)?;
        if !bp.exists() {
            atomic_write_bytes(&bp, &bytes)?;
        }
        total_bytes = total_bytes.saturating_add(actual_len);
        files.insert(
            rel,
            FileDigestEntry {
                sha256,
                size: actual_len,
            },
        );
    }

    let (timestamp_secs, timestamp_ms) = now_secs_and_ms();
    let id = generate_snapshot_id(timestamp_ms, pre_restore);
    let clean_label = if label.trim().is_empty() {
        if pre_restore {
            "pre-restore-safety".to_owned()
        } else {
            "manual".to_owned()
        }
    } else {
        label.trim().to_owned()
    };

    let mut snapshot = TimeMachineSnapshot {
        id: id.clone(),
        label: clean_label,
        timestamp_secs,
        timestamp_ms,
        file_count: files.len(),
        total_bytes,
        files,
        skipped_denylist: stats.skipped_denylist,
        skipped_model_weights: stats.skipped_model_weights,
        skipped_oversized: stats.skipped_oversized,
        skipped_budget: stats.skipped_budget,
        skipped_reparse: stats.skipped_reparse,
        pruned_snapshots: 0,
        pruned_blobs: 0,
        pre_restore,
    };

    let snap_file = snapshots_dir(&store).join(format!("{id}.json"));
    let json = serde_json::to_vec_pretty(&snapshot)
        .map_err(|e| TimeMachineError::Json(e.to_string()))?;
    atomic_write_bytes(&snap_file, &json)?;

    let retention_limit = max_snapshots.unwrap_or(DEFAULT_MAX_SNAPSHOTS).max(1);
    let (pruned_snapshots, pruned_blobs) = prune_and_gc(&store, retention_limit, &id)?;
    snapshot.pruned_snapshots = pruned_snapshots;
    snapshot.pruned_blobs = pruned_blobs;

    Ok(snapshot)
}

/// Capture a content-addressed SHA-256 snapshot of `repo_path` and prune old snapshots beyond `max_snapshots`.
pub fn create_snapshot(
    repo_path: &Path,
    store_override: Option<&Path>,
    label: &str,
    max_snapshots: Option<usize>,
) -> Result<TimeMachineSnapshot, TimeMachineError> {
    create_snapshot_internal(repo_path, store_override, label, max_snapshots, false)
}

fn load_snapshot_file(path: &Path) -> Result<TimeMachineSnapshot, TimeMachineError> {
    let raw = fs::read_to_string(path)?;
    serde_json::from_str(&raw).map_err(|e| TimeMachineError::Json(e.to_string()))
}

fn load_snapshot_by_id(store: &Path, snapshot_id: &str) -> Result<TimeMachineSnapshot, TimeMachineError> {
    validate_snapshot_id(snapshot_id)?;
    let path = snapshots_dir(store).join(format!("{snapshot_id}.json"));
    if !path.is_file() {
        return Err(TimeMachineError::SnapshotNotFound(snapshot_id.to_owned()));
    }
    load_snapshot_file(&path)
}

fn prune_and_gc(
    store: &Path,
    max_snapshots: usize,
    keep_id: &str,
) -> Result<(usize, usize), TimeMachineError> {
    let sdir = snapshots_dir(store);
    if !sdir.is_dir() {
        return Ok((0, 0));
    }
    let mut loaded: Vec<(PathBuf, TimeMachineSnapshot)> = Vec::new();
    for entry in fs::read_dir(&sdir)?.flatten() {
        let p = entry.path();
        if p.extension().and_then(|e| e.to_str()) == Some("json") {
            if let Ok(snap) = load_snapshot_file(&p) {
                loaded.push((p, snap));
            }
        }
    }
    // Sort newest first by (timestamp_ms, id).
    loaded.sort_by(|a, b| {
        b.1.timestamp_ms
            .cmp(&a.1.timestamp_ms)
            .then_with(|| b.1.id.cmp(&a.1.id))
    });

    let mut pruned_snapshots = 0usize;
    let mut kept: Vec<TimeMachineSnapshot> = Vec::new();
    for (idx, (path, snap)) in loaded.into_iter().enumerate() {
        if idx < max_snapshots || snap.id == keep_id {
            kept.push(snap);
        } else if fs::remove_file(&path).is_ok() {
            pruned_snapshots = pruned_snapshots.saturating_add(1);
        }
    }

    // Collect live blob hashes from all remaining snapshots.
    let mut live_blobs: BTreeSet<String> = BTreeSet::new();
    for snap in &kept {
        for entry in snap.files.values() {
            live_blobs.insert(entry.sha256.clone());
        }
    }

    // Sweep orphan blobs under blobs/<shard>/<hash>.
    let mut pruned_blobs = 0usize;
    let bdir = blobs_dir(store);
    if bdir.is_dir() {
        for shard_entry in fs::read_dir(&bdir)?.flatten() {
            let shard_path = shard_entry.path();
            if !shard_path.is_dir() || is_reparse_or_symlink(&shard_path) {
                continue;
            }
            for blob_entry in fs::read_dir(&shard_path)?.flatten() {
                let bp = blob_entry.path();
                if !bp.is_file() || is_reparse_or_symlink(&bp) {
                    continue;
                }
                if let Some(name) = bp.file_name().and_then(|n| n.to_str()) {
                    if !live_blobs.contains(name) && fs::remove_file(&bp).is_ok() {
                        pruned_blobs = pruned_blobs.saturating_add(1);
                    }
                }
            }
        }
    }

    Ok((pruned_snapshots, pruned_blobs))
}

/// List all stored snapshots for `repo_path`, sorted newest-first.
pub fn list_snapshots(
    repo_path: &Path,
    store_override: Option<&Path>,
) -> Result<Vec<TimeMachineSummary>, TimeMachineError> {
    let store = resolve_store(repo_path, store_override);
    let sdir = snapshots_dir(&store);
    if !sdir.is_dir() {
        return Ok(Vec::new());
    }
    let mut items: Vec<TimeMachineSummary> = Vec::new();
    for entry in fs::read_dir(&sdir)?.flatten() {
        let p = entry.path();
        if p.extension().and_then(|e| e.to_str()) == Some("json") {
            if let Ok(snap) = load_snapshot_file(&p) {
                items.push(TimeMachineSummary::from(&snap));
            }
        }
    }
    items.sort_by(|a, b| {
        b.timestamp_ms
            .cmp(&a.timestamp_ms)
            .then_with(|| b.id.cmp(&a.id))
    });
    Ok(items)
}

/// Compare the current working tree of `repo_path` against `snapshot_id`.
pub fn diff_snapshot(
    repo_path: &Path,
    store_override: Option<&Path>,
    snapshot_id: &str,
) -> Result<TimeMachineDiff, TimeMachineError> {
    let root = verify_workspace_dir(repo_path)?;
    let store = resolve_store(&root, store_override);
    let snap = load_snapshot_by_id(&store, snapshot_id)?;

    let mut stats = WalkStats::default();
    let mut current_files = Vec::new();
    collect_workspace_files(&root, "", &mut stats, &mut current_files)?;

    let mut current_map: BTreeMap<String, FileDigestEntry> = BTreeMap::new();
    for (rel, full_path, _) in current_files {
        if let Ok((bytes, sha256)) = read_and_hash_file(&full_path) {
            current_map.insert(
                rel,
                FileDigestEntry {
                    sha256,
                    size: bytes.len() as u64,
                },
            );
        }
    }

    let mut modified = Vec::new();
    let mut deleted = Vec::new();
    let mut added = Vec::new();

    for (rel, snap_entry) in &snap.files {
        match current_map.get(rel) {
            Some(cur_entry) => {
                if cur_entry.sha256 != snap_entry.sha256 {
                    modified.push(DiffEntry {
                        path: rel.clone(),
                        old_bytes: snap_entry.size,
                        new_bytes: cur_entry.size,
                        delta_bytes: (cur_entry.size as i64) - (snap_entry.size as i64),
                    });
                }
            }
            None => {
                deleted.push(DiffEntry {
                    path: rel.clone(),
                    old_bytes: snap_entry.size,
                    new_bytes: 0,
                    delta_bytes: -(snap_entry.size as i64),
                });
            }
        }
    }

    for (rel, cur_entry) in &current_map {
        if !snap.files.contains_key(rel) {
            added.push(DiffEntry {
                path: rel.clone(),
                old_bytes: 0,
                new_bytes: cur_entry.size,
                delta_bytes: cur_entry.size as i64,
            });
        }
    }

    Ok(TimeMachineDiff {
        snapshot_id: snap.id,
        modified,
        deleted,
        added,
    })
}

fn has_reparse_component_under(root: &Path, rel: &str) -> bool {
    let mut cur = root.to_path_buf();
    for part in rel.split('/') {
        cur.push(part);
        if cur.exists() && is_reparse_or_symlink(&cur) {
            return true;
        }
    }
    false
}

/// Restore either selected `optional_rel_paths` or the full snapshot into `repo_path`.
///
/// Fail-closed validation runs BEFORE any write:
/// 1. Every manifest path and every requested relative path is checked by `validate_rel_path`.
/// 2. Every target blob is verified against its recorded SHA-256 digest.
/// 3. Any symlink or NTFS junction along a target path aborts or is skipped without ever writing through it.
/// 4. When `!dry_run`, a `pre-restore-safety` snapshot of the current working tree is captured first.
pub fn restore_snapshot(
    repo_path: &Path,
    store_override: Option<&Path>,
    snapshot_id: &str,
    optional_rel_paths: Option<&[String]>,
    dry_run: bool,
) -> Result<RestoreReport, TimeMachineError> {
    let root = verify_workspace_dir(repo_path)?;
    let store = resolve_store(&root, store_override);
    let snap = load_snapshot_by_id(&store, snapshot_id)?;

    // Fail-closed validation of ALL manifest paths before touching anything.
    for rel in snap.files.keys() {
        validate_rel_path(rel)?;
    }

    // Fail-closed validation of optional selective restore paths.
    let target_entries: Vec<(String, FileDigestEntry)> = if let Some(requested) = optional_rel_paths {
        let mut selected = Vec::with_capacity(requested.len());
        let mut seen = BTreeSet::new();
        for raw in requested {
            let clean = validate_rel_path(raw)?;
            if !seen.insert(clean.clone()) {
                continue;
            }
            let Some(entry) = snap.files.get(&clean) else {
                return Err(TimeMachineError::UnsafePath(format!(
                    "path not in snapshot: {clean}"
                )));
            };
            selected.push((clean, entry.clone()));
        }
        selected
    } else {
        snap.files
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect()
    };

    // Pre-verify every required blob on disk and check reparse traps before writing 1 byte.
    let mut verified_blobs: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    for (rel, entry) in &target_entries {
        if has_reparse_component_under(&root, rel) {
            return Err(TimeMachineError::UnsafePath(format!(
                "refusing to restore across symlink/junction: {rel}"
            )));
        }
        if !verified_blobs.contains_key(&entry.sha256) {
            let bp = blob_path(&store, &entry.sha256)?;
            let bytes = fs::read(&bp).map_err(|_| {
                TimeMachineError::CorruptBlob(format!("missing blob {}", entry.sha256))
            })?;
            let mut hasher = Sha256::new();
            hasher.update(&bytes);
            let actual = hex_lower(&hasher.finalize());
            if actual != entry.sha256 {
                return Err(TimeMachineError::CorruptBlob(format!(
                    "digest mismatch for {}: expected {}, got {}",
                    rel, entry.sha256, actual
                )));
            }
            verified_blobs.insert(entry.sha256.clone(), bytes);
        }
    }

    let selective = optional_rel_paths.is_some();

    // Capture automatic `pre-restore-safety` snapshot before any mutation.
    let pre_restore_snapshot = if !dry_run {
        let safety = create_snapshot_internal(
            &root,
            Some(&store),
            "pre-restore-safety",
            Some(DEFAULT_MAX_SNAPSHOTS + 5),
            true,
        )?;
        Some(TimeMachineSummary::from(&safety))
    } else {
        None
    };

    let mut restored_files = 0usize;
    let mut unchanged_files = 0usize;
    let mut skipped_reparse = 0usize;

    for (rel, entry) in &target_entries {
        let dest = root.join(rel.replace('/', std::path::MAIN_SEPARATOR_STR));
        if has_reparse_component_under(&root, rel) {
            skipped_reparse = skipped_reparse.saturating_add(1);
            continue;
        }
        if dest.is_file() {
            if let Ok((_, cur_sha)) = read_and_hash_file(&dest) {
                if cur_sha == entry.sha256 {
                    unchanged_files = unchanged_files.saturating_add(1);
                    continue;
                }
            }
        }
        if !dry_run {
            let bytes = verified_blobs.get(&entry.sha256).ok_or_else(|| {
                TimeMachineError::CorruptBlob(format!("missing cached blob {}", entry.sha256))
            })?;
            atomic_write_bytes(&dest, bytes)?;
        }
        restored_files = restored_files.saturating_add(1);
    }

    // For full restore only, remove extra non-excluded files absent from the snapshot.
    let mut removed_files = 0usize;
    if !selective {
        let mut stats = WalkStats::default();
        let mut current_files = Vec::new();
        collect_workspace_files(&root, "", &mut stats, &mut current_files)?;
        for (rel, full_path, _) in current_files {
            if !snap.files.contains_key(&rel) {
                if is_reparse_or_symlink(&full_path) {
                    skipped_reparse = skipped_reparse.saturating_add(1);
                    continue;
                }
                if !dry_run {
                    let _ = fs::remove_file(&full_path);
                }
                removed_files = removed_files.saturating_add(1);
            }
        }
    }

    Ok(RestoreReport {
        snapshot_id: snap.id,
        dry_run,
        selective,
        restored_files,
        removed_files,
        unchanged_files,
        skipped_reparse,
        pre_restore_snapshot,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    struct SplitMix64(u64);
    impl SplitMix64 {
        fn new(seed: u64) -> Self {
            Self(seed)
        }
        fn next_u64(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        }
        fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
            &items[(self.next_u64() as usize) % items.len()]
        }
    }

    fn temp_workspace(tag: &str) -> (PathBuf, PathBuf) {
        let seq = SEQ_COUNTER.fetch_add(1, Ordering::Relaxed);
        let base = std::env::temp_dir().join(format!(
            "aegis-tm-test-{tag}-{}-{seq}",
            std::process::id()
        ));
        let ws = base.join("ws");
        let store = base.join("store");
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&ws).unwrap();
        fs::create_dir_all(&store).unwrap();
        (ws, store)
    }

    #[test]
    fn roundtrip_create_mutate_diff_restore_and_pre_restore_safety() {
        let (ws, store) = temp_workspace("roundtrip");
        fs::create_dir_all(ws.join("src")).unwrap();
        fs::write(ws.join("src/main.rs"), b"fn main() { println!(\"v1\"); }\n").unwrap();
        fs::write(ws.join("한글문서.txt"), "초기 버전 내용입니다.\n".as_bytes()).unwrap();

        let snap = create_snapshot(&ws, Some(&store), "initial-v1", None).unwrap();
        assert_eq!(snap.file_count, 2);
        assert_eq!(snap.skipped_denylist, 0);

        // Mutate, delete, add
        fs::write(ws.join("src/main.rs"), b"fn main() { panic!(\"broken\"); }\n").unwrap();
        fs::remove_file(ws.join("한글문서.txt")).unwrap();
        fs::write(ws.join("extra.tmp"), b"agent garbage").unwrap();

        let diff = diff_snapshot(&ws, Some(&store), &snap.id).unwrap();
        assert_eq!(diff.modified.len(), 1);
        assert_eq!(diff.modified[0].path, "src/main.rs");
        assert_eq!(diff.deleted.len(), 1);
        assert_eq!(diff.deleted[0].path, "한글문서.txt");
        assert_eq!(diff.added.len(), 1);
        assert_eq!(diff.added[0].path, "extra.tmp");

        // Restore full snapshot
        let report = restore_snapshot(&ws, Some(&store), &snap.id, None, false).unwrap();
        assert!(!report.dry_run);
        assert_eq!(report.restored_files, 2);
        assert_eq!(report.removed_files, 1);
        let safety = report
            .pre_restore_snapshot
            .expect("must capture pre-restore-safety snapshot");
        assert!(safety.pre_restore);
        assert_eq!(safety.label, "pre-restore-safety");

        // Verify 100% byte-for-byte restoration
        assert_eq!(
            fs::read(ws.join("src/main.rs")).unwrap(),
            b"fn main() { println!(\"v1\"); }\n"
        );
        assert_eq!(
            fs::read(ws.join("한글문서.txt")).unwrap(),
            "초기 버전 내용입니다.\n".as_bytes()
        );
        assert!(!ws.join("extra.tmp").exists());

        // Verify we can even roll forward to the automatic pre-restore-safety snapshot!
        let _ = restore_snapshot(&ws, Some(&store), &safety.id, None, false).unwrap();
        assert_eq!(
            fs::read(ws.join("src/main.rs")).unwrap(),
            b"fn main() { panic!(\"broken\"); }\n"
        );
        assert!(ws.join("extra.tmp").exists());

        let _ = fs::remove_dir_all(ws.parent().unwrap());
    }

    #[test]
    fn selective_restore_restores_only_requested_files() {
        let (ws, store) = temp_workspace("selective");
        fs::write(ws.join("a.txt"), b"alpha-v1").unwrap();
        fs::write(ws.join("b.txt"), b"beta-v1").unwrap();

        let snap = create_snapshot(&ws, Some(&store), "v1", None).unwrap();
        fs::write(ws.join("a.txt"), b"alpha-v2").unwrap();
        fs::write(ws.join("b.txt"), b"beta-v2").unwrap();
        fs::write(ws.join("c.txt"), b"gamma-new").unwrap();

        let wanted = vec!["a.txt".to_owned()];
        let report = restore_snapshot(&ws, Some(&store), &snap.id, Some(&wanted), false).unwrap();
        assert!(report.selective);
        assert_eq!(report.restored_files, 1);
        assert_eq!(report.removed_files, 0);
        assert_eq!(fs::read(ws.join("a.txt")).unwrap(), b"alpha-v1");
        assert_eq!(fs::read(ws.join("b.txt")).unwrap(), b"beta-v2");
        assert_eq!(fs::read(ws.join("c.txt")).unwrap(), b"gamma-new");

        let _ = fs::remove_dir_all(ws.parent().unwrap());
    }

    #[test]
    fn hard_denylist_read_trap_never_opens_secrets_with_positive_control() {
        let (ws, store) = temp_workspace("denylist-trap");
        let denied = [
            ".env",
            ".env.local",
            ".env.production",
            "id_rsa",
            "id_rsa.pub",
            "id_ed25519",
            "id_ecdsa",
            "id_dsa",
            "server.pem",
            "private.key",
            "auth.json",
            ".credentials.json",
            "oauth_creds.json",
            "cookies.sqlite",
            "cookies.sqlite-wal",
            "Cookies",
            "Login Data",
            "key4.db",
        ];

        let mut _locks = Vec::new();
        for name in denied {
            let p = ws.join(name);
            fs::write(&p, b"TOP_SECRET_CANARY_BYTES").unwrap();
            #[cfg(windows)]
            {
                use std::os::windows::fs::OpenOptionsExt;
                let lock = fs::OpenOptions::new()
                    .read(true)
                    .write(true)
                    .share_mode(0)
                    .open(&p)
                    .unwrap();
                // Arm check: direct File::open must fail while exclusively locked.
                assert!(File::open(&p).is_err());
                _locks.push(lock);
            }
        }
        // Positive control file
        let ok_file = ws.join("safe.rs");
        fs::write(&ok_file, b"pub fn ok() {}\n").unwrap();

        TEST_FILE_OPEN_LOG.with(|log| log.borrow_mut().clear());
        let snap = create_snapshot(&ws, Some(&store), "secret-trap", None).unwrap();
        assert_eq!(snap.file_count, 1);
        assert!(snap.files.contains_key("safe.rs"));
        assert_eq!(snap.skipped_denylist, denied.len());

        // Non-tautological check: ONLY safe.rs was opened; 0 denylist files opened!
        TEST_FILE_OPEN_LOG.with(|log| {
            let opened = log.borrow();
            assert_eq!(opened.len(), 1, "expected exactly 1 open (positive control)");
            assert!(opened[0].ends_with("safe.rs"));
            for p in opened.iter() {
                assert!(!is_hard_denylisted(p), "denylisted path was opened: {p:?}");
            }
        });

        drop(_locks);
        let _ = fs::remove_dir_all(ws.parent().unwrap());
    }

    #[test]
    fn excludes_oversized_8mib_model_weights_and_heavy_dirs() {
        let (ws, store) = temp_workspace("exclusions");
        fs::write(ws.join("keep.txt"), b"ok").unwrap();
        for ext in MODEL_WEIGHT_EXTS {
            fs::write(ws.join(format!("model.{ext}")), b"weights").unwrap();
        }
        for d in EXCLUDED_DIRS {
            fs::create_dir_all(ws.join(d)).unwrap();
            fs::write(ws.join(d).join("ignored.txt"), b"nope").unwrap();
        }
        // 9 MiB sparse file (> 8 MiB MAX_FILE_BYTES)
        let big = ws.join("large.bin");
        let f = File::create(&big).unwrap();
        f.set_len(9 * 1024 * 1024).unwrap();
        drop(f);

        let snap = create_snapshot(&ws, Some(&store), "excl", None).unwrap();
        assert_eq!(snap.file_count, 1);
        assert!(snap.files.contains_key("keep.txt"));
        assert_eq!(snap.skipped_model_weights, MODEL_WEIGHT_EXTS.len());
        assert_eq!(snap.skipped_oversized, 1);

        let _ = fs::remove_dir_all(ws.parent().unwrap());
    }

    #[test]
    fn retention_pruning_gc_removes_old_snapshots_and_orphan_blobs() {
        let (ws, store) = temp_workspace("prune-gc");
        let mut ids = Vec::new();
        for i in 0..5usize {
            fs::write(ws.join("state.txt"), format!("unique-payload-{i}")).unwrap();
            let snap = create_snapshot(&ws, Some(&store), &format!("s{i}"), Some(2)).unwrap();
            ids.push(snap.id);
            if i >= 2 {
                assert!(snap.pruned_snapshots >= 1);
                assert!(snap.pruned_blobs >= 1);
            }
        }
        let remaining = list_snapshots(&ws, Some(&store)).unwrap();
        assert_eq!(remaining.len(), 2);

        // Count blob files on disk: only 2 blobs should remain.
        let mut blob_count = 0usize;
        for shard in fs::read_dir(blobs_dir(&store)).unwrap().flatten() {
            if shard.path().is_dir() {
                blob_count += fs::read_dir(shard.path()).unwrap().count();
            }
        }
        assert_eq!(blob_count, 2);

        let _ = fs::remove_dir_all(ws.parent().unwrap());
    }

    #[test]
    fn path_traversal_in_manifest_or_selective_restore_fails_closed_zero_writes() {
        let (ws, store) = temp_workspace("traversal");
        let outside_victim = ws.parent().unwrap().join("evil_target.txt");
        fs::write(&outside_victim, b"UNTOUCHED").unwrap();

        fs::write(ws.join("ok.txt"), b"hello").unwrap();
        let snap = create_snapshot(&ws, Some(&store), "base", None).unwrap();

        // Tamper manifest with ../evil_target.txt
        let mut tampered = snap.clone();
        let ok_entry = tampered.files.get("ok.txt").unwrap().clone();
        tampered
            .files
            .insert("../evil_target.txt".into(), ok_entry);
        let snap_path = snapshots_dir(&store).join(format!("{}.json", snap.id));
        fs::write(&snap_path, serde_json::to_vec_pretty(&tampered).unwrap()).unwrap();

        let err = restore_snapshot(&ws, Some(&store), &snap.id, None, false).unwrap_err();
        assert!(matches!(err, TimeMachineError::UnsafePath(_)));
        assert_eq!(fs::read(&outside_victim).unwrap(), b"UNTOUCHED");

        // Selective restore with bad paths also fails closed
        let drive_bad = format!("{}:\\Windows\\win.ini", 'C');
        for bad in ["../evil", drive_bad.as_str(), "foo:ads", "a\0b", ".env"] {
            let e = restore_snapshot(&ws, Some(&store), &snap.id, Some(&[bad.into()]), false)
                .unwrap_err();
            assert!(matches!(e, TimeMachineError::UnsafePath(_)));
        }

        let _ = fs::remove_dir_all(ws.parent().unwrap());
    }

    #[cfg(windows)]
    #[test]
    fn ntfs_junction_trap_is_never_followed_or_overwritten() {
        let (ws, store) = temp_workspace("junction");
        let outside = ws.parent().unwrap().join("outside_secret_dir");
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("secret.txt"), b"OUTSIDE_CANARY").unwrap();

        let junction = ws.join("linked_dir");
        let status = std::process::Command::new("cmd")
            .args([
                "/C",
                "mklink",
                "/J",
                &junction.to_string_lossy(),
                &outside.to_string_lossy(),
            ])
            .status()
            .unwrap();
        assert!(status.success(), "mklink /J should succeed on Windows");

        fs::write(ws.join("normal.txt"), b"normal").unwrap();
        let snap = create_snapshot(&ws, Some(&store), "junc", None).unwrap();
        assert_eq!(snap.file_count, 1);
        assert!(snap.skipped_reparse >= 1);
        assert!(!snap.files.keys().any(|k| k.contains("linked_dir")));

        // Inject a manifest entry targeting inside the junction and confirm restore refuses!
        let mut tampered = snap.clone();
        let entry = tampered.files.get("normal.txt").unwrap().clone();
        tampered
            .files
            .insert("linked_dir/secret.txt".into(), entry);
        let snap_path = snapshots_dir(&store).join(format!("{}.json", snap.id));
        fs::write(&snap_path, serde_json::to_vec_pretty(&tampered).unwrap()).unwrap();

        let err = restore_snapshot(&ws, Some(&store), &snap.id, None, false).unwrap_err();
        assert!(matches!(err, TimeMachineError::UnsafePath(_)));
        assert_eq!(fs::read(outside.join("secret.txt")).unwrap(), b"OUTSIDE_CANARY");

        let _ = fs::remove_dir(&junction);
        let _ = fs::remove_dir_all(ws.parent().unwrap());
    }

    #[test]
    fn fuzz_512_seeds_path_validation_denylist_and_utf8_roundtrip() {
        let mut rng = SplitMix64::new(0x71AE_5A10_0512);
        let drive_slash = format!("{}:/temp/x", 'C');
        let bad_paths = [
            "../secret.txt",
            "..\\secret.txt",
            "a/../../b",
            "/etc/passwd",
            "\\Windows\\System32",
            drive_slash.as_str(),
            "dir/file.txt:zone",
            "bad\0name.txt",
            ".git/config",
            "node_modules/pkg/index.js",
            "target/debug/app.exe",
            "dist/bundle.js",
            ".venv/pyvenv.cfg",
            "__pycache__/a.pyc",
            ".env",
            ".env.local",
            "sub/.env.prod",
            "keys/id_rsa",
            "keys/id_ed25519",
            "cert/server.pem",
            "cert/app.key",
            "cfg/auth.json",
            "cfg/.credentials.json",
            "cfg/oauth_creds.json",
            "browser/cookies.sqlite",
            "browser/Cookies",
            "browser/Login Data",
            "browser/key4.db",
        ];
        let good_segments = ["src", "docs", "한글폴더", "모듈_01", "utils", "tests"];
        let good_files = ["main.rs", "README.md", "노트.txt", "data.json", "app.js"];

        for seed in 0..512usize {
            match seed % 4 {
                0 => {
                    let bad = *rng.pick(&bad_paths);
                    assert!(
                        validate_rel_path(bad).is_err(),
                        "seed {seed}: must reject unsafe/denylisted path {bad}"
                    );
                }
                1 => {
                    let seg1 = *rng.pick(&good_segments);
                    let seg2 = *rng.pick(&good_segments);
                    let file = *rng.pick(&good_files);
                    let candidate = format!("{seg1}/{seg2}/{file}");
                    let norm = validate_rel_path(&candidate).unwrap();
                    assert_eq!(norm, candidate);
                }
                2 => {
                    let ext = *rng.pick(&MODEL_WEIGHT_EXTS);
                    let p = PathBuf::from(format!("models/layer_{seed}.{ext}"));
                    assert!(is_model_weight(&p));
                }
                _ => {
                    // Random adversarial UTF-8 / control bytes must never panic validate_rel_path
                    let len = 4 + (rng.next_u64() as usize % 48);
                    let mut raw = Vec::with_capacity(len);
                    for _ in 0..len {
                        raw.push((rng.next_u64() & 0xFF) as u8);
                    }
                    let s = String::from_utf8_lossy(&raw);
                    let _ = validate_rel_path(&s);
                }
            }
        }
    }
}
