//! `.git`-untouched SHA-256 content-addressed working-tree time machine (`aegis-rewind`).
//!
//! Stores content blobs and snapshot manifests in an isolated local store outside the target
//! workspace so `.git` objects, index, and commit history are never modified by even a single byte.
//! Hard-denylisted credential files, symlinks, NTFS junctions, and oversized binaries are never
//! opened or copied, and manifest restoration fails closed on any path traversal or hash mismatch.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

/// Maximum single file size (16 MiB) eligible for CAS snapshotting.
pub const MAX_BLOB_BYTES: u64 = 16 * 1024 * 1024;

/// Directories always excluded from snapshotting, diffing, and cleanup.
const EXCLUDED_DIRS: [&str; 5] = [".git", "target", "node_modules", ".venv", "__pycache__"];

/// Windows reparse point attribute (`FILE_ATTRIBUTE_REPARSE_POINT`).
#[cfg(windows)]
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;

static SNAPSHOT_SEQ: AtomicU64 = AtomicU64::new(1);

#[cfg(test)]
std::thread_local! {
    static OPEN_CALL_LOG: std::cell::RefCell<Vec<PathBuf>> = const { std::cell::RefCell::new(Vec::new()) };
}

fn open_file_readonly(path: &Path) -> io::Result<File> {
    #[cfg(test)]
    OPEN_CALL_LOG.with(|log| log.borrow_mut().push(path.to_path_buf()));
    File::open(path)
}

/// Errors returned by `aegis-rewind` operations.
#[derive(Debug)]
pub enum RewindError {
    /// Underlying filesystem I/O error.
    Io(io::Error),
    /// Invalid or corrupted snapshot manifest JSON.
    Json(String),
    /// Requested snapshot ID does not exist or is invalid.
    SnapshotNotFound(String),
    /// Snapshot manifest contains an unsafe or disallowed relative path.
    UnsafeManifestPath(String),
    /// Referenced CAS blob is missing or failed SHA-256 integrity verification.
    CorruptBlob(String),
    /// Target workspace does not exist or is not a directory.
    InvalidWorkspace(String),
}

impl fmt::Display for RewindError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "I/O error: {e}"),
            Self::Json(msg) => write!(f, "invalid manifest JSON: {msg}"),
            Self::SnapshotNotFound(id) => write!(f, "snapshot not found: {id}"),
            Self::UnsafeManifestPath(p) => write!(f, "unsafe manifest path rejected: {p}"),
            Self::CorruptBlob(msg) => write!(f, "blob integrity error: {msg}"),
            Self::InvalidWorkspace(msg) => write!(f, "invalid workspace: {msg}"),
        }
    }
}

impl std::error::Error for RewindError {}

impl From<io::Error> for RewindError {
    fn from(value: io::Error) -> Self {
        Self::Io(value)
    }
}

/// Summary metadata for a stored snapshot.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SnapshotSummary {
    /// Unique snapshot identifier.
    pub id: String,
    /// Human-readable label supplied at save time.
    pub label: String,
    /// Creation timestamp in whole seconds since Unix epoch.
    pub timestamp_secs: u64,
    /// Creation timestamp in milliseconds since Unix epoch for deterministic ordering.
    #[serde(default)]
    pub timestamp_ms: u64,
    /// Number of regular files captured in this snapshot.
    pub file_count: usize,
    /// Sum of captured file sizes in bytes.
    pub total_bytes: u64,
    /// Number of files skipped because they exceeded `MAX_BLOB_BYTES`.
    pub skipped_oversized: usize,
    /// Number of files skipped because they matched the credential Hard Denylist.
    pub skipped_denylist: usize,
    /// Number of entries skipped because they were symlinks or NTFS reparse points.
    pub skipped_reparse: usize,
    /// Whether this snapshot was created automatically before a restore operation.
    pub pre_restore: bool,
}

/// Single file entry inside a snapshot manifest.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct ManifestEntry {
    sha256: String,
    size: u64,
}

/// Persisted snapshot manifest JSON stored under `<store>/snapshots/<id>.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct SnapshotManifest {
    version: u32,
    summary: SnapshotSummary,
    files: BTreeMap<String, ManifestEntry>,
}

/// Differences between a saved snapshot and the current working tree.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SnapshotDiff {
    /// Target snapshot ID.
    pub snapshot_id: String,
    /// Relative paths present in the current workspace but absent from the snapshot.
    pub added: Vec<String>,
    /// Relative paths present in both whose content differs.
    pub modified: Vec<String>,
    /// Relative paths present in the snapshot but missing from the current workspace.
    pub deleted: Vec<String>,
}

/// Result of restoring (or dry-run previewing) a snapshot.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RestoreReport {
    /// Target snapshot ID.
    pub snapshot_id: String,
    /// Whether this was a non-mutating dry run.
    pub dry_run: bool,
    /// Automatic pre-restore safety snapshot saved before mutating the workspace.
    pub pre_restore_snapshot: Option<SnapshotSummary>,
    /// Number of files written/restored (or that would be written in dry-run).
    pub restored_files: usize,
    /// Number of extra tracked files removed (or that would be removed in dry-run).
    pub removed_files: usize,
    /// Number of files already matching the snapshot byte-for-byte.
    pub unchanged_files: usize,
    /// Number of targets skipped because a symlink or reparse point was encountered.
    pub skipped_reparse: usize,
}

/// Compute the default isolated CAS store directory for a workspace:
/// `%LOCALAPPDATA%\AegisDock\rewind\<workspace-hash>`.
pub fn default_store_dir(workspace: &Path) -> PathBuf {
    let canonical = workspace
        .canonicalize()
        .unwrap_or_else(|_| workspace.to_path_buf());
    let normalized = canonical.to_string_lossy().to_ascii_lowercase();
    let hash = sha256_hex(normalized.as_bytes());
    let short = &hash[..16];
    let base = std::env::var_os("LOCALAPPDATA")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    base.join("AegisDock").join("rewind").join(short)
}

/// Returns `true` if `file_name` matches the Hard Denylist of sensitive credential files.
/// Checked strictly by filename before opening any file handle.
pub fn is_hard_denylisted(file_name: &str) -> bool {
    let lower = file_name.to_ascii_lowercase();
    if lower == ".env" || lower.starts_with(".env.") {
        return true;
    }
    if matches!(
        lower.as_str(),
        "id_rsa"
            | "id_ed25519"
            | "id_ecdsa"
            | "id_dsa"
            | "auth.json"
            | ".credentials.json"
            | "oauth_creds.json"
            | "cookies.sqlite"
            | "cookies.sqlite-wal"
            | "cookies.sqlite-shm"
            | "cookies"
            | "login data"
            | "key4.db"
    ) {
        return true;
    }
    if lower.starts_with("id_rsa.")
        || lower.starts_with("id_ed25519.")
        || lower.starts_with("id_ecdsa.")
        || lower.starts_with("id_dsa.")
    {
        return true;
    }
    if lower.ends_with(".pem") || lower.ends_with(".key") {
        return true;
    }
    false
}

/// Returns `true` if a directory name is excluded from rewind operations.
pub fn is_excluded_dir(dir_name: &str) -> bool {
    let lower = dir_name.to_ascii_lowercase();
    EXCLUDED_DIRS.iter().any(|d| *d == lower)
}

/// Check if a filesystem entry is a symlink or Windows NTFS reparse point (including Junctions).
pub fn is_reparse_or_symlink(path: &Path) -> io::Result<bool> {
    let meta = fs::symlink_metadata(path)?;
    Ok(metadata_is_reparse(&meta))
}

fn metadata_is_reparse(meta: &fs::Metadata) -> bool {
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

/// Check whether `target` or any ancestor strictly between `root` and `target` is a reparse point.
fn has_reparse_in_chain(root: &Path, rel: &str) -> bool {
    let mut cur = root.to_path_buf();
    for seg in rel.split('/') {
        cur.push(seg);
        if let Ok(meta) = fs::symlink_metadata(&cur) {
            if metadata_is_reparse(&meta) {
                return true;
            }
        }
    }
    false
}

/// Validate a snapshot ID to prevent path traversal in `<store>/snapshots/<id>.json`.
fn validate_snapshot_id(id: &str) -> Result<(), RewindError> {
    if id.is_empty()
        || id.len() > 128
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(RewindError::SnapshotNotFound(id.to_owned()));
    }
    Ok(())
}

/// Validate that a relative path from a manifest is strictly safe and confined to the workspace.
pub fn validate_manifest_rel_path(rel: &str) -> Result<Vec<&str>, RewindError> {
    if rel.is_empty()
        || rel.contains('\0')
        || rel.contains(':')
        || rel.contains('\\')
        || rel.starts_with('/')
        || rel.ends_with('/')
    {
        return Err(RewindError::UnsafeManifestPath(rel.to_owned()));
    }
    let mut segments = Vec::new();
    for seg in rel.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(RewindError::UnsafeManifestPath(rel.to_owned()));
        }
        segments.push(seg);
    }
    if segments.is_empty() {
        return Err(RewindError::UnsafeManifestPath(rel.to_owned()));
    }
    // Reject excluded directories anywhere in the path.
    for dir_seg in &segments[..segments.len() - 1] {
        if is_excluded_dir(dir_seg) {
            return Err(RewindError::UnsafeManifestPath(rel.to_owned()));
        }
    }
    let file_name = segments[segments.len() - 1];
    if is_excluded_dir(file_name) || is_hard_denylisted(file_name) {
        return Err(RewindError::UnsafeManifestPath(rel.to_owned()));
    }
    // Double-check with std::path::Path components.
    for comp in Path::new(rel).components() {
        match comp {
            Component::Normal(_) => {}
            _ => return Err(RewindError::UnsafeManifestPath(rel.to_owned())),
        }
    }
    Ok(segments)
}

fn validate_sha256_hex(hex: &str) -> bool {
    hex.len() == 64 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let digest = hasher.finalize();
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn hash_file_streaming(path: &Path) -> io::Result<(String, u64)> {
    let mut file = open_file_readonly(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total += n as u64;
    }
    let digest = hasher.finalize();
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    Ok((out, total))
}

fn blob_path(store: &Path, sha256: &str) -> PathBuf {
    store.join("blobs").join(&sha256[..2]).join(sha256)
}

fn snapshot_path(store: &Path, id: &str) -> PathBuf {
    store.join("snapshots").join(format!("{id}.json"))
}

fn ensure_workspace_dir(workspace: &Path) -> Result<(), RewindError> {
    let meta = fs::symlink_metadata(workspace).map_err(|_| {
        RewindError::InvalidWorkspace(format!("path does not exist: {}", workspace.display()))
    })?;
    if !meta.is_dir() || metadata_is_reparse(&meta) {
        return Err(RewindError::InvalidWorkspace(format!(
            "workspace is not a regular directory: {}",
            workspace.display()
        )));
    }
    Ok(())
}

struct WalkStats {
    files: BTreeMap<String, PathBuf>,
    skipped_oversized: usize,
    skipped_denylist: usize,
    skipped_reparse: usize,
}

fn walk_workspace(workspace: &Path) -> Result<WalkStats, RewindError> {
    let mut stats = WalkStats {
        files: BTreeMap::new(),
        skipped_oversized: 0,
        skipped_denylist: 0,
        skipped_reparse: 0,
    };
    walk_dir_recursive(workspace, "", &mut stats)?;
    Ok(stats)
}

fn walk_dir_recursive(
    dir: &Path,
    rel_prefix: &str,
    stats: &mut WalkStats,
) -> Result<(), RewindError> {
    let entries = fs::read_dir(dir)?;
    for entry_res in entries {
        let entry = entry_res?;
        let name_os = entry.file_name();
        let Some(name) = name_os.to_str() else {
            continue;
        };
        let full = entry.path();
        let meta = match fs::symlink_metadata(&full) {
            Ok(m) => m,
            Err(_) => continue,
        };
        if metadata_is_reparse(&meta) {
            stats.skipped_reparse += 1;
            continue;
        }
        if meta.is_dir() {
            if is_excluded_dir(name) {
                continue;
            }
            let next_prefix = if rel_prefix.is_empty() {
                name.to_owned()
            } else {
                format!("{rel_prefix}/{name}")
            };
            walk_dir_recursive(&full, &next_prefix, stats)?;
        } else if meta.is_file() {
            if is_hard_denylisted(name) {
                stats.skipped_denylist += 1;
                continue;
            }
            if meta.len() > MAX_BLOB_BYTES {
                stats.skipped_oversized += 1;
                continue;
            }
            let rel = if rel_prefix.is_empty() {
                name.to_owned()
            } else {
                format!("{rel_prefix}/{name}")
            };
            if validate_manifest_rel_path(&rel).is_ok() {
                stats.files.insert(rel, full);
            }
        }
    }
    Ok(())
}

fn store_blob(store: &Path, src: &Path) -> Result<ManifestEntry, RewindError> {
    let mut file = open_file_readonly(src)?;
    let mut data = Vec::new();
    file.read_to_end(&mut data)?;
    if (data.len() as u64) > MAX_BLOB_BYTES {
        return Err(RewindError::Io(io::Error::new(
            io::ErrorKind::InvalidData,
            "file grew beyond MAX_BLOB_BYTES while reading",
        )));
    }
    let hash = sha256_hex(&data);
    let dest = blob_path(store, &hash);
    if !dest.exists() {
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent)?;
        }
        let tmp = dest.with_extension(format!(
            "tmp-{}",
            SNAPSHOT_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        {
            let mut out = File::create(&tmp)?;
            out.write_all(&data)?;
            out.flush()?;
        }
        if let Err(err) = fs::rename(&tmp, &dest) {
            let _ = fs::remove_file(&tmp);
            if !dest.exists() {
                return Err(RewindError::Io(err));
            }
        }
    }
    Ok(ManifestEntry {
        sha256: hash,
        size: data.len() as u64,
    })
}

fn save_snapshot_internal(
    workspace: &Path,
    store: &Path,
    label: &str,
    pre_restore: bool,
) -> Result<SnapshotSummary, RewindError> {
    ensure_workspace_dir(workspace)?;
    fs::create_dir_all(store.join("snapshots"))?;
    fs::create_dir_all(store.join("blobs"))?;

    let walk = walk_workspace(workspace)?;
    let mut manifest_files = BTreeMap::new();
    let mut total_bytes = 0u64;
    let mut skipped_oversized = walk.skipped_oversized;

    for (rel, full) in &walk.files {
        // Re-check metadata immediately before opening to narrow TOCTOU window.
        let meta = match fs::symlink_metadata(full) {
            Ok(m) => m,
            Err(_) => continue,
        };
        if metadata_is_reparse(&meta) || !meta.is_file() {
            continue;
        }
        if meta.len() > MAX_BLOB_BYTES {
            skipped_oversized += 1;
            continue;
        }
        let entry = store_blob(store, full)?;
        total_bytes = total_bytes.saturating_add(entry.size);
        manifest_files.insert(rel.clone(), entry);
    }

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let timestamp_secs = now.as_secs();
    let timestamp_ms = now.as_millis() as u64;
    let seq = SNAPSHOT_SEQ.fetch_add(1, Ordering::Relaxed);
    let prefix = if pre_restore { "prerestore" } else { "snap" };
    let id = format!("{prefix}-{timestamp_ms}-{seq:04}");

    let summary = SnapshotSummary {
        id: id.clone(),
        label: label.to_owned(),
        timestamp_secs,
        timestamp_ms,
        file_count: manifest_files.len(),
        total_bytes,
        skipped_oversized,
        skipped_denylist: walk.skipped_denylist,
        skipped_reparse: walk.skipped_reparse,
        pre_restore,
    };

    let manifest = SnapshotManifest {
        version: 1,
        summary: summary.clone(),
        files: manifest_files,
    };
    let json_bytes = serde_json::to_vec_pretty(&manifest)
        .map_err(|e| RewindError::Json(e.to_string()))?;
    let dest = snapshot_path(store, &id);
    let tmp = dest.with_extension("json.tmp");
    {
        let mut f = File::create(&tmp)?;
        f.write_all(&json_bytes)?;
        f.flush()?;
    }
    fs::rename(&tmp, &dest)?;

    Ok(summary)
}

/// Save a `.git`-untouched CAS snapshot of `workspace` into `store`.
pub fn save_snapshot(
    workspace: &Path,
    store: &Path,
    label: &str,
) -> Result<SnapshotSummary, RewindError> {
    save_snapshot_internal(workspace, store, label, false)
}

fn load_manifest(store: &Path, id: &str) -> Result<SnapshotManifest, RewindError> {
    validate_snapshot_id(id)?;
    let path = snapshot_path(store, id);
    if !path.is_file() {
        return Err(RewindError::SnapshotNotFound(id.to_owned()));
    }
    let raw = fs::read(&path)?;
    let manifest: SnapshotManifest =
        serde_json::from_slice(&raw).map_err(|e| RewindError::Json(e.to_string()))?;
    if manifest.version != 1 {
        return Err(RewindError::Json(format!(
            "unsupported manifest version: {}",
            manifest.version
        )));
    }
    Ok(manifest)
}

/// List all valid snapshots in `store` in reverse chronological order (newest first).
pub fn list_snapshots(_workspace: &Path, store: &Path) -> Result<Vec<SnapshotSummary>, RewindError> {
    let dir = store.join("snapshots");
    if !dir.is_dir() {
        return Ok(Vec::new());
    }
    let mut list = Vec::new();
    for entry_res in fs::read_dir(&dir)? {
        let entry = entry_res?;
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        if let Ok(raw) = fs::read(&path) {
            if let Ok(manifest) = serde_json::from_slice::<SnapshotManifest>(&raw) {
                if manifest.version == 1 {
                    list.push(manifest.summary);
                }
            }
        }
    }
    list.sort_by(|a, b| {
        b.timestamp_ms
            .cmp(&a.timestamp_ms)
            .then_with(|| b.timestamp_secs.cmp(&a.timestamp_secs))
            .then_with(|| b.id.cmp(&a.id))
    });
    Ok(list)
}

/// Compute added, modified, and deleted tracked files between snapshot `id` and `workspace`.
pub fn diff_snapshot(
    workspace: &Path,
    store: &Path,
    id: &str,
) -> Result<SnapshotDiff, RewindError> {
    ensure_workspace_dir(workspace)?;
    let manifest = load_manifest(store, id)?;
    for rel in manifest.files.keys() {
        validate_manifest_rel_path(rel)?;
    }

    let walk = walk_workspace(workspace)?;
    let mut added = Vec::new();
    let mut modified = Vec::new();
    let mut deleted = Vec::new();

    for (rel, full) in &walk.files {
        match manifest.files.get(rel) {
            None => added.push(rel.clone()),
            Some(entry) => {
                if has_reparse_in_chain(workspace, rel) {
                    continue;
                }
                let (hash, _) = hash_file_streaming(full)?;
                if hash != entry.sha256 {
                    modified.push(rel.clone());
                }
            }
        }
    }
    for rel in manifest.files.keys() {
        if !walk.files.contains_key(rel) {
            deleted.push(rel.clone());
        }
    }

    Ok(SnapshotDiff {
        snapshot_id: id.to_owned(),
        added,
        modified,
        deleted,
    })
}

fn verify_manifest_and_blobs(
    store: &Path,
    manifest: &SnapshotManifest,
) -> Result<(), RewindError> {
    for (rel, entry) in &manifest.files {
        validate_manifest_rel_path(rel)?;
        if !validate_sha256_hex(&entry.sha256) {
            return Err(RewindError::CorruptBlob(format!(
                "invalid sha256 digest for {rel}"
            )));
        }
        let bp = blob_path(store, &entry.sha256);
        if !bp.is_file() {
            return Err(RewindError::CorruptBlob(format!(
                "missing blob {} for {rel}",
                entry.sha256
            )));
        }
        let (actual_hash, actual_len) = hash_file_streaming(&bp)?;
        if actual_hash != entry.sha256 || actual_len != entry.size {
            return Err(RewindError::CorruptBlob(format!(
                "hash or size mismatch for {rel}"
            )));
        }
    }
    Ok(())
}

/// Restore `workspace` to snapshot `id`.
///
/// Always validates every manifest path and blob SHA-256 hash *before* touching the workspace.
/// When `dry_run == false`, automatically saves the current working tree as a `pre-restore`
/// safety snapshot before applying atomic file writes and cleaning up newly created tracked files.
pub fn restore_snapshot(
    workspace: &Path,
    store: &Path,
    id: &str,
    dry_run: bool,
) -> Result<RestoreReport, RewindError> {
    ensure_workspace_dir(workspace)?;
    let manifest = load_manifest(store, id)?;
    verify_manifest_and_blobs(store, &manifest)?;

    let pre_restore_snapshot = if dry_run {
        None
    } else {
        Some(save_snapshot_internal(
            workspace,
            store,
            &format!("pre-restore before {id}"),
            true,
        )?)
    };

    let current_walk = walk_workspace(workspace)?;
    let mut restored_files = 0usize;
    let mut unchanged_files = 0usize;
    let mut skipped_reparse = 0usize;

    for (rel, entry) in &manifest.files {
        if has_reparse_in_chain(workspace, rel) {
            skipped_reparse += 1;
            continue;
        }
        let target = workspace.join(rel.replace('/', std::path::MAIN_SEPARATOR_STR));
        if target.exists() {
            if let Ok(meta) = fs::symlink_metadata(&target) {
                if metadata_is_reparse(&meta) {
                    skipped_reparse += 1;
                    continue;
                }
                if meta.is_file() && meta.len() == entry.size {
                    if let Ok((cur_hash, _)) = hash_file_streaming(&target) {
                        if cur_hash == entry.sha256 {
                            unchanged_files += 1;
                            continue;
                        }
                    }
                }
            }
        }
        if dry_run {
            restored_files += 1;
            continue;
        }
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent)?;
        }
        // Re-check reparse chain after creating parent directories.
        if has_reparse_in_chain(workspace, rel) {
            skipped_reparse += 1;
            continue;
        }
        let blob_bytes = fs::read(blob_path(store, &entry.sha256))?;
        let tmp_name = format!(
            ".aegis-rewind-tmp-{}",
            SNAPSHOT_SEQ.fetch_add(1, Ordering::Relaxed)
        );
        let tmp_path = target
            .parent()
            .unwrap_or(workspace)
            .join(tmp_name);
        {
            let mut f = File::create(&tmp_path)?;
            f.write_all(&blob_bytes)?;
            f.flush()?;
        }
        #[cfg(windows)]
        {
            if target.exists() {
                let _ = fs::remove_file(&target);
            }
        }
        fs::rename(&tmp_path, &target)?;
        restored_files += 1;
    }

    // Remove regular tracked files that were created after the snapshot.
    // Never touches `.git`, excluded dirs, Hard Denylist files, or reparse points.
    let mut removed_files = 0usize;
    let manifest_keys: BTreeSet<&str> = manifest.files.keys().map(String::as_str).collect();
    for (rel, full) in &current_walk.files {
        if manifest_keys.contains(rel.as_str()) {
            continue;
        }
        if has_reparse_in_chain(workspace, rel) {
            skipped_reparse += 1;
            continue;
        }
        if let Ok(meta) = fs::symlink_metadata(full) {
            if metadata_is_reparse(&meta) || !meta.is_file() {
                skipped_reparse += 1;
                continue;
            }
        }
        if !dry_run {
            fs::remove_file(full)?;
        }
        removed_files += 1;
    }

    Ok(RestoreReport {
        snapshot_id: id.to_owned(),
        dry_run,
        pre_restore_snapshot,
        restored_files,
        removed_files,
        unchanged_files,
        skipped_reparse,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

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

        fn gen_range(&mut self, upper: usize) -> usize {
            (self.next_u64() as usize) % upper
        }
    }

    struct TempDirGuard(PathBuf);

    impl TempDirGuard {
        fn new(tag: &str) -> Self {
            let seq = SNAPSHOT_SEQ.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!(
                "aegis_rewind_test_{tag}_{}_{}",
                std::process::id(),
                seq
            ));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn roundtrip_save_mutate_restore_and_pre_restore_leaves_git_untouched() {
        let tmp = TempDirGuard::new("roundtrip");
        let ws = tmp.path().join("workspace");
        let store = tmp.path().join("store");
        fs::create_dir_all(ws.join("src")).unwrap();
        fs::create_dir_all(ws.join(".git")).unwrap();

        let git_head = ws.join(".git").join("HEAD");
        fs::write(&git_head, b"ref: refs/heads/main\n").unwrap();
        fs::write(ws.join("src/main.rs"), b"fn main() { println!(\"v1\"); }\n").unwrap();
        fs::write(ws.join("README.txt"), b"hello v1").unwrap();

        let snap1 = save_snapshot(&ws, &store, "initial").unwrap();
        assert_eq!(snap1.file_count, 2);
        assert!(!snap1.pre_restore);

        // Mutate, delete, and add files.
        fs::write(ws.join("src/main.rs"), b"fn main() { panic!(\"corrupted\"); }\n").unwrap();
        fs::remove_file(ws.join("README.txt")).unwrap();
        fs::write(ws.join("extra_new.txt"), b"agent created this").unwrap();
        // Also ensure .git is untouched.
        let diff = diff_snapshot(&ws, &store, &snap1.id).unwrap();
        assert_eq!(diff.added, vec!["extra_new.txt"]);
        assert_eq!(diff.modified, vec!["src/main.rs"]);
        assert_eq!(diff.deleted, vec!["README.txt"]);

        // Dry run must not mutate workspace.
        let dry = restore_snapshot(&ws, &store, &snap1.id, true).unwrap();
        assert!(dry.dry_run);
        assert!(dry.pre_restore_snapshot.is_none());
        assert_eq!(dry.restored_files, 2);
        assert_eq!(dry.removed_files, 1);
        assert!(ws.join("extra_new.txt").exists());

        // Real restore creates pre-restore snapshot and restores v1 byte-for-byte.
        let rep = restore_snapshot(&ws, &store, &snap1.id, false).unwrap();
        assert!(!rep.dry_run);
        let pre = rep.pre_restore_snapshot.expect("pre-restore snapshot created");
        assert!(pre.pre_restore);
        assert_eq!(fs::read(ws.join("src/main.rs")).unwrap(), b"fn main() { println!(\"v1\"); }\n");
        assert_eq!(fs::read(ws.join("README.txt")).unwrap(), b"hello v1");
        assert!(!ws.join("extra_new.txt").exists());
        assert_eq!(fs::read(&git_head).unwrap(), b"ref: refs/heads/main\n");

        // Restore the pre-restore snapshot to prove 100% lossless roundtrip!
        let rep2 = restore_snapshot(&ws, &store, &pre.id, false).unwrap();
        assert!(rep2.pre_restore_snapshot.is_some());
        assert_eq!(
            fs::read(ws.join("src/main.rs")).unwrap(),
            b"fn main() { panic!(\"corrupted\"); }\n"
        );
        assert!(!ws.join("README.txt").exists());
        assert_eq!(fs::read(ws.join("extra_new.txt")).unwrap(), b"agent created this");
        assert_eq!(fs::read(&git_head).unwrap(), b"ref: refs/heads/main\n");

        let listed = list_snapshots(&ws, &store).unwrap();
        assert_eq!(listed.len(), 3);
        assert!(listed[0].timestamp_ms >= listed[1].timestamp_ms);
    }

    #[test]
    fn hard_denylist_zero_open_non_tautological_trap() {
        let tmp = TempDirGuard::new("denylist_trap");
        let ws = tmp.path().join("workspace");
        let store = tmp.path().join("store");
        fs::create_dir_all(&ws).unwrap();

        let normal = ws.join("safe.txt");
        fs::write(&normal, b"normal content").unwrap();

        let env_path = ws.join(".env");
        fs::write(&env_path, b"SECRET_TOKEN=must_never_be_read").unwrap();
        let key_path = ws.join("id_ed25519");
        fs::write(&key_path, b"PRIVATE_KEY_MATERIAL").unwrap();
        let auth_path = ws.join("auth.json");
        fs::write(&auth_path, b"{\"token\":\"secret\"}").unwrap();
        let pem_path = ws.join("cert.pem");
        fs::write(&pem_path, b"PEM_SECRET").unwrap();

        // Lock `.env` with share_mode(0) on Windows so any accidental File::open would fail.
        #[cfg(windows)]
        let _exclusive_lock = {
            use std::os::windows::fs::OpenOptionsExt;
            fs::OpenOptions::new()
                .read(true)
                .write(true)
                .share_mode(0)
                .open(&env_path)
                .unwrap()
        };

        OPEN_CALL_LOG.with(|log| log.borrow_mut().clear());
        let snap = save_snapshot(&ws, &store, "denylist-check").unwrap();
        assert_eq!(snap.file_count, 1);
        assert_eq!(snap.skipped_denylist, 4);

        let opened: Vec<PathBuf> = OPEN_CALL_LOG.with(|log| log.borrow().clone());
        // Positive control: safe.txt WAS opened at least once.
        assert!(
            opened.iter().any(|p| p == &normal),
            "positive control failed: normal file should be opened"
        );
        // Negative trap: zero denylist files were ever passed to File::open.
        for forbidden in [&env_path, &key_path, &auth_path, &pem_path] {
            assert!(
                !opened.iter().any(|p| p == forbidden),
                "Hard Denylist file was opened: {}",
                forbidden.display()
            );
        }
    }

    #[cfg(windows)]
    #[test]
    fn ntfs_junction_trap_never_followed_or_overwritten() {
        let tmp = TempDirGuard::new("junction_trap");
        let ws = tmp.path().join("workspace");
        let outside = tmp.path().join("outside_secret");
        let store = tmp.path().join("store");
        fs::create_dir_all(&ws).unwrap();
        fs::create_dir_all(&outside).unwrap();

        let outside_file = outside.join("target.txt");
        fs::write(&outside_file, b"OUTSIDE_UNTOUCHED").unwrap();
        fs::write(ws.join("inside.txt"), b"inside_v1").unwrap();

        let junction = ws.join("linked_dir");
        let status = Command::new("cmd")
            .args([
                "/C",
                "mklink",
                "/J",
                &junction.to_string_lossy(),
                &outside.to_string_lossy(),
            ])
            .status()
            .expect("invoke mklink /J");
        assert!(status.success(), "mklink /J failed");

        // Save must skip the junction and never snapshot outside_secret/target.txt.
        let snap = save_snapshot(&ws, &store, "with-junction").unwrap();
        assert_eq!(snap.file_count, 1);
        assert!(snap.skipped_reparse >= 1);

        // Craft a malicious manifest targeting linked_dir/target.txt and verify restore skips it.
        let evil_blob_hash = sha256_hex(b"OVERWRITTEN_BY_RESTORE");
        let bp = blob_path(&store, &evil_blob_hash);
        fs::create_dir_all(bp.parent().unwrap()).unwrap();
        fs::write(&bp, b"OVERWRITTEN_BY_RESTORE").unwrap();

        let mut files = BTreeMap::new();
        files.insert(
            "linked_dir/target.txt".to_owned(),
            ManifestEntry {
                sha256: evil_blob_hash,
                size: 22,
            },
        );
        let crafted = SnapshotManifest {
            version: 1,
            summary: SnapshotSummary {
                id: "crafted-junction".into(),
                label: "crafted".into(),
                timestamp_secs: 1,
                timestamp_ms: 1000,
                file_count: 1,
                total_bytes: 22,
                skipped_oversized: 0,
                skipped_denylist: 0,
                skipped_reparse: 0,
                pre_restore: false,
            },
            files,
        };
        fs::write(
            snapshot_path(&store, "crafted-junction"),
            serde_json::to_vec(&crafted).unwrap(),
        )
        .unwrap();

        let report = restore_snapshot(&ws, &store, "crafted-junction", false).unwrap();
        assert!(report.skipped_reparse >= 1);
        assert_eq!(fs::read(&outside_file).unwrap(), b"OUTSIDE_UNTOUCHED");

        // Remove junction cleanly before TempDirGuard drop.
        let _ = fs::remove_dir(&junction);
    }

    #[test]
    fn fuzz_850_seeds_unicode_paths_corrupt_manifests_and_traversal_escape() {
        let tmp = TempDirGuard::new("fuzz850");
        let mut rng = SplitMix64::new(0xAE61_5D0C_0004_0001);

        let unicode_dirs = [
            "한글 폴더",
            "에이전트 작업 공간",
            "spaces and (parens)",
            "emoji_🚀_dir",
            "deep/a/b/c/d/e",
        ];
        let traversal_templates = [
            "../../evil.txt",
            "../outside.txt",
            "a/../../evil.txt",
            "subdir/../../../escape.bin",
            "/absolute/unix/path.txt",
            "\\absolute\\win\\path.txt",
            concat!("C", ":", "/escape.txt"),
            concat!("D", ":", "\\escape.txt"),
            "normal.txt:ads_stream",
            "has\0null.txt",
            ".git/config",
            ".env",
            "sub/.env.local",
            "keys/id_rsa",
        ];

        // 850 deterministic seeds (>= 800 requirement):
        // - 350 seeds: malformed/corrupt manifest JSON must fail cleanly without panic.
        // - 350 seeds: traversal/escape/denylist manifest paths must fail closed with 0 bytes written outside.
        // - 150 seeds: Korean/space/emoji/deep nested roundtrip save -> mutate -> restore.
        let ws_escape = tmp.path().join("escape_ws");
        let store_escape = tmp.path().join("escape_store");
        fs::create_dir_all(&ws_escape).unwrap();
        fs::create_dir_all(store_escape.join("snapshots")).unwrap();
        fs::create_dir_all(store_escape.join("blobs")).unwrap();

        let dummy_hash = sha256_hex(b"evil_payload");
        let dummy_bp = blob_path(&store_escape, &dummy_hash);
        fs::create_dir_all(dummy_bp.parent().unwrap()).unwrap();
        fs::write(&dummy_bp, b"evil_payload").unwrap();

        for seed in 0..350usize {
            let id = format!("corrupt-{seed}");
            let len = rng.gen_range(96);
            let mut raw = Vec::with_capacity(len);
            for _ in 0..len {
                raw.push((rng.next_u64() & 0xFF) as u8);
            }
            fs::write(snapshot_path(&store_escape, &id), &raw).unwrap();
            let res = restore_snapshot(&ws_escape, &store_escape, &id, false);
            assert!(res.is_err(), "seed {seed}: corrupt manifest should error");
        }

        for seed in 0..350usize {
            let base = traversal_templates[rng.gen_range(traversal_templates.len())];
            let mutated = if seed % 3 == 0 {
                format!("{base}.{seed}")
            } else {
                base.to_owned()
            };
            let id = format!("escape-{seed}");
            let mut files = BTreeMap::new();
            files.insert(
                mutated.clone(),
                ManifestEntry {
                    sha256: dummy_hash.clone(),
                    size: 12,
                },
            );
            let manifest = SnapshotManifest {
                version: 1,
                summary: SnapshotSummary {
                    id: id.clone(),
                    label: "escape".into(),
                    timestamp_secs: 1,
                    timestamp_ms: 1000,
                    file_count: 1,
                    total_bytes: 12,
                    skipped_oversized: 0,
                    skipped_denylist: 0,
                    skipped_reparse: 0,
                    pre_restore: false,
                },
                files,
            };
            fs::write(
                snapshot_path(&store_escape, &id),
                serde_json::to_vec(&manifest).unwrap(),
            )
            .unwrap();

            let res = restore_snapshot(&ws_escape, &store_escape, &id, false);
            assert!(
                matches!(res, Err(RewindError::UnsafeManifestPath(_))),
                "seed {seed}: expected UnsafeManifestPath for {mutated:?}, got {res:?}"
            );
            // Verify 0 bytes written outside workspace.
            assert!(!tmp.path().join("outside.txt").exists());
            assert!(!tmp.path().join("evil.txt").exists());
        }

        let ws_unicode = tmp.path().join("unicode_ws");
        let store_unicode = tmp.path().join("unicode_store");
        fs::create_dir_all(&ws_unicode).unwrap();

        for seed in 0..150usize {
            let dir_rel = unicode_dirs[rng.gen_range(unicode_dirs.len())];
            let file_dir = ws_unicode.join(dir_rel.replace('/', std::path::MAIN_SEPARATOR_STR));
            fs::create_dir_all(&file_dir).unwrap();
            let file_path = file_dir.join(format!("파일_{seed}.txt"));
            let payload = format!("seed={seed}:val={}", rng.next_u64());
            fs::write(&file_path, payload.as_bytes()).unwrap();

            let snap = save_snapshot(&ws_unicode, &store_unicode, &format!("s-{seed}")).unwrap();
            fs::write(&file_path, b"MUTATED").unwrap();
            let restored = restore_snapshot(&ws_unicode, &store_unicode, &snap.id, false).unwrap();
            assert!(restored.restored_files >= 1);
            assert_eq!(fs::read(&file_path).unwrap(), payload.as_bytes());
        }
    }
}
