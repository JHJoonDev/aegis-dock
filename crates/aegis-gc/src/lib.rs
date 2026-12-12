//! Session-safe, fail-closed cache garbage collector for AI coding agents.
//!
//! Safety invariants:
//! 1. **Pre-flight Active Session Gate (Fail-Closed)**: Refuses deletion when any AI coding
//!    agent process is running or recent session files were touched (< 10 minutes) or a worker
//!    lock DB shows active work.
//! 2. **Recursive Hard Denylist + NTFS Reparse/Junction/Symlink Block**: Never deletes or
//!    traverses into credentials, settings, `.env*`, SQLite DBs, `AGENTS.md`/`CLAUDE.md`,
//!    `skills`, `memories`, `.git`, symlinks, or Windows NTFS junctions.
//! 3. **Dry-Run Default + Recycle Bin Priority**: Always previews reclaimable bytes first;
//!    execution moves eligible entries to the Windows Recycle Bin by default.

#![warn(missing_docs)]

use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

const HARD_DENY_EXACT: &[&str] = &[
    ".credentials.json",
    "oauth_creds.json",
    "id_rsa",
    "id_ed25519",
    "id_ecdsa",
    "id_dsa",
    "cookies",
    "login data",
    "web data",
    "logins.json",
    "local state",
    "accounts",
    "settings.json",
    "trustedfolders.json",
    "projects.json",
    "state.json",
    "installation_id",
    "argv.json",
    "extensions",
    "skills",
    "plugins",
    "memories",
    "config",
    "antigravity-browser-profile",
    "models_cache.json",
    "version.json",
    "master_control_board.md",
    "herdr_worker_protocol.md",
    "herdr_worker_locks.db",
    ".agents",
    ".git",
];

const AGENT_PROCESS_NAMES: &[&str] = &[
    "claude.exe",
    "codex.exe",
    "cursor.exe",
    "agy.exe",
    "herdr.exe",
    "herdr-core.exe",
];

/// Stage classification for a cache GC candidate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GcStage {
    /// Stage 1: safe agent debug logs and temporary scratch files (>= 60 min old).
    Stage1SafeCache,
    /// Stage 2: opt-in 30-day stale build artifacts (`node_modules`, `.venv`, `target`).
    Stage2StaleBuild,
}

/// One detected active AI coding agent session blocking GC execution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActiveSession {
    /// Detection source (`process`, `recent_activity`, `lock_file`).
    pub source: String,
    /// Short label describing the active session.
    pub label: String,
}

/// Result of pre-flight active session detection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BusyStatus {
    /// True when any active session or lock is present (GC apply MUST block).
    pub is_busy: bool,
    /// Detected active sessions.
    pub sessions: Vec<ActiveSession>,
}

/// One reclaimable directory or file candidate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GcCandidate {
    /// Absolute filesystem path.
    pub path: PathBuf,
    /// Safe display label (basename / category, avoiding exposing full user path in HUD).
    pub label: String,
    /// Stage 1 or Stage 2.
    pub stage: GcStage,
    /// Reclaimable size in bytes.
    pub bytes: u64,
    /// Number of regular files inside this candidate.
    pub file_count: usize,
    /// Age in minutes since most recent modification.
    pub age_minutes: u64,
}

/// Configuration for planning or applying cache GC.
#[derive(Debug, Clone)]
pub struct GcOptions {
    /// User home directory (`%USERPROFILE%`).
    pub home_dir: PathBuf,
    /// Workspace roots scanned for Stage 2 stale build directories when enabled.
    pub workspace_roots: Vec<PathBuf>,
    /// Minimum age in minutes for Stage 1 candidates (default 60).
    pub min_age_minutes: u64,
    /// Minimum age in days for Stage 2 stale build artifacts (default 30).
    pub stage2_min_age_days: u64,
    /// Whether to include Stage 2 stale build artifacts.
    pub include_stage2: bool,
    /// Recent-activity window in seconds for busy-session detection (default 600 = 10 min).
    pub active_window_secs: u64,
    /// Whether to inspect live OS processes for running agents (true in production).
    pub check_running_processes: bool,
    /// Prefer moving reclaimed entries to Windows Recycle Bin.
    pub use_recycle_bin: bool,
}

impl GcOptions {
    /// Construct conservative defaults for the current user's profile.
    pub fn default_for_current_user(
        workspace_roots: Vec<PathBuf>,
        include_stage2: bool,
        min_age_minutes: u64,
        use_recycle_bin: bool,
    ) -> Self {
        let home_dir = std::env::var_os("USERPROFILE")
            .or_else(|| std::env::var_os("HOME"))
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("."));
        Self {
            home_dir,
            workspace_roots,
            min_age_minutes: min_age_minutes.max(10),
            stage2_min_age_days: 30,
            include_stage2,
            active_window_secs: 600,
            check_running_processes: true,
            use_recycle_bin,
        }
    }
}

/// Dry-run preview plan produced without modifying any files.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GcPlan {
    /// Pre-flight active session status.
    pub busy: BusyStatus,
    /// Reclaimable candidates passing allowlist, age, and denylist checks.
    pub candidates: Vec<GcCandidate>,
    /// Total Stage 1 reclaimable bytes.
    pub stage1_bytes: u64,
    /// Total Stage 2 reclaimable bytes.
    pub stage2_bytes: u64,
    /// Combined reclaimable bytes.
    pub total_bytes: u64,
    /// Number of paths skipped due to hard denylist or reparse points.
    pub protected_skips: usize,
}

/// Execution outcome of `apply_gc`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GcExecutionResult {
    /// `applied`, `skipped_busy`, or `nothing_to_clean`.
    pub status: String,
    /// Pre-flight busy status snapshot.
    pub busy: BusyStatus,
    /// Number of candidates reclaimed.
    pub reclaimed_items: usize,
    /// Total bytes reclaimed.
    pub reclaimed_bytes: u64,
    /// Number of errors encountered (non-fatal).
    pub errors: usize,
    /// Whether Recycle Bin transfer was used.
    pub used_recycle_bin: bool,
}

/// Return `true` if `path` or any component matches the recursive hard denylist.
pub fn is_hard_denied(path: &Path) -> bool {
    for comp in path.components() {
        if matches!(comp, std::path::Component::ParentDir) {
            return true;
        }
        let Some(name) = comp.as_os_str().to_str() else {
            continue;
        };
        let lower = name.to_ascii_lowercase();
        if HARD_DENY_EXACT.contains(&lower.as_str()) {
            return true;
        }
        if lower.starts_with("claude.md")
            || lower.starts_with("gemini.md")
            || lower.starts_with("agents.md")
            || lower.starts_with("settings.json")
            || lower.starts_with("keybindings.json")
            || lower.starts_with("orca-agent-view.json")
            || lower.starts_with("auth.json")
            || lower.starts_with("credentials.json")
            || lower.starts_with("config.toml")
            || lower.starts_with("hooks.json")
            || lower.starts_with(".env")
            || lower.ends_with(".sqlite")
            || lower.ends_with(".sqlite-wal")
            || lower.ends_with(".sqlite-shm")
            || lower.ends_with(".db")
            || lower.ends_with(".db-wal")
            || lower.ends_with(".db-shm")
            || lower.contains("keyring")
            || lower.ends_with(".pem")
            || lower.ends_with(".key")
            || lower.ends_with(".p12")
            || lower.ends_with(".pfx")
        {
            return true;
        }
    }
    false
}

/// Check `target` and every intermediate ancestor down to (and including) `stop_root`
/// for symlinks or Windows NTFS junctions/reparse points (fail-closed).
pub fn has_reparse_ancestor(stop_root: &Path, target: &Path) -> bool {
    let mut current = Some(target);
    while let Some(cur) = current {
        if is_reparse_or_symlink(cur) {
            return true;
        }
        if cur == stop_root {
            break;
        }
        current = cur.parent();
    }
    false
}

/// Return `true` for symlinks, Windows NTFS junctions, or any reparse point (fail-closed).
pub fn is_reparse_or_symlink(path: &Path) -> bool {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return true;
    };
    if meta.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return true;
        }
    }
    false
}

/// Return `true` if `path` or ANY descendant is hard-denied or a reparse point/junction/symlink.
pub fn has_nested_hard_denied(path: &Path) -> bool {
    if is_hard_denied(path) || is_reparse_or_symlink(path) {
        return true;
    }
    let Ok(meta) = fs::symlink_metadata(path) else {
        return true;
    };
    if !meta.is_dir() {
        return false;
    }
    let mut stack = vec![path.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            return true;
        };
        for entry in entries {
            let Ok(entry) = entry else {
                return true;
            };
            let child = entry.path();
            if is_hard_denied(&child) || is_reparse_or_symlink(&child) {
                return true;
            }
            if let Ok(cm) = fs::symlink_metadata(&child) {
                if cm.is_dir() {
                    stack.push(child);
                }
            } else {
                return true;
            }
        }
    }
    false
}

/// Inspect active AI coding agent processes, recent session activity, and worker lock markers.
pub fn check_busy_state(opts: &GcOptions) -> BusyStatus {
    let mut sessions = Vec::new();

    if opts.check_running_processes {
        for proc_name in running_agent_processes() {
            sessions.push(ActiveSession {
                source: "process".into(),
                label: proc_name,
            });
        }
    }

    let now = SystemTime::now();
    let window = Duration::from_secs(opts.active_window_secs);
    let mut activity_dirs = vec![
        ("Claude session".to_string(), opts.home_dir.join(".claude").join("projects")),
        ("Claude env".to_string(), opts.home_dir.join(".claude").join("session-env")),
        ("Codex sessions".to_string(), opts.home_dir.join(".codex").join("sessions")),
        (
            "Antigravity ACP brain".to_string(),
            opts.home_dir
                .join(".gemini")
                .join("antigravity-acp")
                .join("brain"),
        ),
        (
            "Antigravity CLI brain".to_string(),
            opts.home_dir
                .join(".gemini")
                .join("antigravity-cli")
                .join("brain"),
        ),
        (
            "OpenBot tmp".to_string(),
            opts.home_dir.join("OpenBot").join("Shared").join("tmp"),
        ),
    ];
    if let Ok(entries) = fs::read_dir(&opts.home_dir) {
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(name_str) = name.to_str() else { continue; };
            if name_str.to_ascii_lowercase().starts_with(".claude-") {
                let base = entry.path();
                activity_dirs.push((format!("{name_str} projects"), base.join("projects")));
                activity_dirs.push((format!("{name_str} session-env"), base.join("session-env")));
            }
        }
    }
    for (label, dir) in activity_dirs {
        if dir.is_dir() && !is_reparse_or_symlink(&dir) && has_recent_activity(&dir, now, window, 3)
        {
            sessions.push(ActiveSession {
                source: "recent_activity".into(),
                label,
            });
        }
    }

    let shared_dir = opts.home_dir.join("OpenBot").join("Shared");
    let lock_candidates = [
        shared_dir.join("herdr_worker_locks.db"),
        shared_dir.join("herdr_worker_locks.db-wal"),
        shared_dir.join("herdr_worker_locks.db-shm"),
    ];
    for lock_file in lock_candidates {
        if lock_file.is_file() {
            let recent = match fs::metadata(&lock_file).and_then(|m| m.modified()) {
                Ok(modified) => match now.duration_since(modified) {
                    Ok(age) => age < window,
                    Err(_) => true,
                },
                Err(_) => true,
            };
            if recent {
                sessions.push(ActiveSession {
                    source: "lock_file".into(),
                    label: "Active Herdr worker lease".into(),
                });
                break;
            }
        }
    }

    BusyStatus {
        is_busy: !sessions.is_empty(),
        sessions,
    }
}

fn has_recent_activity(dir: &Path, now: SystemTime, window: Duration, max_depth: usize) -> bool {
    if max_depth == 0 || is_reparse_or_symlink(dir) {
        return false;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return true;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        if is_reparse_or_symlink(&p) {
            continue;
        }
        if let Ok(meta) = fs::symlink_metadata(&p) {
            if let Ok(modified) = meta.modified() {
                let is_recent = match now.duration_since(modified) {
                    Ok(age) => age < window,
                    Err(_) => true,
                };
                if is_recent {
                    return true;
                }
            }
            if meta.is_dir() && has_recent_activity(&p, now, window, max_depth - 1) {
                return true;
            }
        }
    }
    false
}

#[cfg(windows)]
fn running_agent_processes() -> Vec<String> {
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
    };

    let mut found = Vec::new();
    unsafe {
        let Ok(snapshot) = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) else {
            // Fail-closed if process snapshot cannot be inspected.
            return vec!["process-snapshot-unavailable".into()];
        };
        let mut entry = PROCESSENTRY32W {
            dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };
        if Process32FirstW(snapshot, &mut entry).is_ok() {
            loop {
                let len = entry
                    .szExeFile
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(entry.szExeFile.len());
                let exe = String::from_utf16_lossy(&entry.szExeFile[..len]).to_ascii_lowercase();
                if AGENT_PROCESS_NAMES.contains(&exe.as_str()) && !found.contains(&exe) {
                    found.push(exe);
                }
                if Process32NextW(snapshot, &mut entry).is_err() {
                    break;
                }
            }
        }
        let _ = CloseHandle(snapshot);
    }
    found
}

#[cfg(not(windows))]
fn running_agent_processes() -> Vec<String> {
    Vec::new()
}

fn measure_tree(path: &Path) -> Option<(usize, u64, SystemTime)> {
    if is_reparse_or_symlink(path) {
        return None;
    }
    let meta = fs::symlink_metadata(path).ok()?;
    let mut latest = meta.modified().unwrap_or(SystemTime::now());
    if meta.is_file() {
        return Some((1, meta.len(), latest));
    }
    let mut files = 0usize;
    let mut bytes = 0u64;
    let mut stack = vec![path.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let p = entry.path();
            if is_reparse_or_symlink(&p) {
                return None;
            }
            let Ok(cm) = fs::symlink_metadata(&p) else {
                continue;
            };
            if let Ok(mt) = cm.modified() {
                if mt > latest {
                    latest = mt;
                }
            }
            if cm.is_dir() {
                stack.push(p);
            } else if cm.is_file() {
                files = files.saturating_add(1);
                bytes = bytes.saturating_add(cm.len());
            }
        }
    }
    Some((files, bytes, latest))
}

/// Build a read-only dry-run cache GC plan.
pub fn plan_gc(opts: &GcOptions) -> GcPlan {
    let busy = check_busy_state(opts);
    let now = SystemTime::now();
    let min_age_s1 = Duration::from_secs(opts.min_age_minutes.saturating_mul(60));
    let min_age_s2 = Duration::from_secs(opts.stage2_min_age_days.saturating_mul(86_400));

    let mut candidates = Vec::new();
    let mut protected_skips = 0usize;

    // Stage 1: conservative allowlisted agent debug/temp caches
    let stage1_roots = [
        ("Claude debug", opts.home_dir.join(".claude").join("debug")),
        ("Claude todos", opts.home_dir.join(".claude").join("todos")),
        ("Codex logs", opts.home_dir.join(".codex").join("log")),
        ("Codex tmp", opts.home_dir.join(".codex").join("tmp")),
        ("Gemini tmp", opts.home_dir.join(".gemini").join("tmp")),
    ];

    for (cat, root) in stage1_roots {
        if !root.is_dir() || has_reparse_ancestor(&opts.home_dir, &root) {
            continue;
        }
        let Ok(entries) = fs::read_dir(&root) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if has_nested_hard_denied(&path) {
                protected_skips += 1;
                continue;
            }
            let Some((files, bytes, latest)) = measure_tree(&path) else {
                protected_skips += 1;
                continue;
            };
            if files == 0 && bytes == 0 {
                continue;
            }
            let age = now.duration_since(latest).unwrap_or(Duration::ZERO);
            if age < min_age_s1 {
                continue;
            }
            let name = path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("cache");
            let label = format!("{cat} / {name}");
            candidates.push(GcCandidate {
                path,
                label,
                stage: GcStage::Stage1SafeCache,
                bytes,
                file_count: files,
                age_minutes: age.as_secs() / 60,
            });
        }
    }

    // Stage 2: opt-in 30-day stale build artifacts in user-registered workspaces
    if opts.include_stage2 {
        for ws in &opts.workspace_roots {
            if !ws.is_dir() || has_reparse_ancestor(&opts.home_dir, ws) {
                continue;
            }
            for artifact in ["node_modules", ".venv", "target"] {
                let target = ws.join(artifact);
                if !target.is_dir() {
                    continue;
                }
                if has_nested_hard_denied(&target) {
                    protected_skips += 1;
                    continue;
                }
                let Some((files, bytes, latest)) = measure_tree(&target) else {
                    protected_skips += 1;
                    continue;
                };
                let age = now.duration_since(latest).unwrap_or(Duration::ZERO);
                if age < min_age_s2 {
                    continue;
                }
                let ws_name = ws.file_name().and_then(|n| n.to_str()).unwrap_or("workspace");
                candidates.push(GcCandidate {
                    path: target,
                    label: format!("{ws_name} / {artifact}"),
                    stage: GcStage::Stage2StaleBuild,
                    bytes,
                    file_count: files,
                    age_minutes: age.as_secs() / 60,
                });
            }
        }
    }

    candidates.sort_by_key(|a| std::cmp::Reverse(a.bytes));
    let stage1_bytes = candidates
        .iter()
        .filter(|c| c.stage == GcStage::Stage1SafeCache)
        .map(|c| c.bytes)
        .fold(0u64, u64::saturating_add);
    let stage2_bytes = candidates
        .iter()
        .filter(|c| c.stage == GcStage::Stage2StaleBuild)
        .map(|c| c.bytes)
        .fold(0u64, u64::saturating_add);

    GcPlan {
        busy,
        candidates,
        stage1_bytes,
        stage2_bytes,
        total_bytes: stage1_bytes.saturating_add(stage2_bytes),
        protected_skips,
    }
}

/// Apply cache GC strictly gated by the pre-flight busy check and recursive hard denylist.
pub fn apply_gc(opts: &GcOptions) -> GcExecutionResult {
    let plan = plan_gc(opts);
    if plan.busy.is_busy {
        return GcExecutionResult {
            status: "skipped_busy".into(),
            busy: plan.busy,
            reclaimed_items: 0,
            reclaimed_bytes: 0,
            errors: 0,
            used_recycle_bin: opts.use_recycle_bin,
        };
    }
    if plan.candidates.is_empty() {
        return GcExecutionResult {
            status: "nothing_to_clean".into(),
            busy: plan.busy,
            reclaimed_items: 0,
            reclaimed_bytes: 0,
            errors: 0,
            used_recycle_bin: opts.use_recycle_bin,
        };
    }

    let mut reclaimed_items = 0usize;
    let mut reclaimed_bytes = 0u64;
    let mut errors = 0usize;

    for cand in &plan.candidates {
        // Re-verify active session lock and reparse/hard-deny invariants before every deletion.
        let current_busy = check_busy_state(opts);
        if current_busy.is_busy {
            return GcExecutionResult {
                status: "skipped_busy".into(),
                busy: current_busy,
                reclaimed_items,
                reclaimed_bytes,
                errors,
                used_recycle_bin: opts.use_recycle_bin,
            };
        }
        if has_reparse_ancestor(&opts.home_dir, &cand.path) || has_nested_hard_denied(&cand.path) {
            continue;
        }
        let ok = if opts.use_recycle_bin {
            move_to_recycle_bin(&cand.path)
        } else {
            delete_file_by_file(&cand.path)
        };
        if ok {
            reclaimed_items += 1;
            reclaimed_bytes = reclaimed_bytes.saturating_add(cand.bytes);
        } else {
            errors += 1;
        }
    }

    GcExecutionResult {
        status: "applied".into(),
        busy: plan.busy,
        reclaimed_items,
        reclaimed_bytes,
        errors,
        used_recycle_bin: opts.use_recycle_bin,
    }
}

#[cfg(windows)]
fn move_to_recycle_bin(path: &Path) -> bool {
    use std::os::windows::ffi::OsStrExt;
    use windows::core::PCWSTR;
    use windows::Win32::UI::Shell::{
        SHFileOperationW, FOF_ALLOWUNDO, FOF_NOCONFIRMATION, FOF_NOERRORUI, FOF_SILENT, FO_DELETE,
        SHFILEOPSTRUCTW,
    };

    let mut wide: Vec<u16> = path.as_os_str().encode_wide().collect();
    // Double-NUL terminated path list required by SHFileOperationW.
    wide.push(0);
    wide.push(0);
    let mut op = SHFILEOPSTRUCTW {
        wFunc: FO_DELETE,
        pFrom: PCWSTR(wide.as_ptr()),
        fFlags: (FOF_ALLOWUNDO | FOF_NOCONFIRMATION | FOF_SILENT | FOF_NOERRORUI).0 as u16,
        ..Default::default()
    };
    unsafe { SHFileOperationW(&mut op) == 0 && !op.fAnyOperationsAborted.as_bool() }
}

#[cfg(not(windows))]
fn move_to_recycle_bin(path: &Path) -> bool {
    delete_file_by_file(path)
}

/// Safe non-following file-by-file deletion (never blind `remove_dir_all`).
fn delete_file_by_file(target: &Path) -> bool {
    if has_nested_hard_denied(target) {
        return false;
    }
    let Ok(meta) = fs::symlink_metadata(target) else {
        return false;
    };
    if meta.is_file() {
        return fs::remove_file(target).is_ok();
    }
    let mut files = Vec::new();
    let mut dirs = Vec::new();
    let mut stack = vec![target.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            return false;
        };
        for entry in entries.flatten() {
            let child = entry.path();
            if is_hard_denied(&child) || is_reparse_or_symlink(&child) {
                return false;
            }
            let Ok(cm) = fs::symlink_metadata(&child) else {
                return false;
            };
            if cm.is_dir() {
                dirs.push(child.clone());
                stack.push(child);
            } else {
                files.push(child);
            }
        }
    }
    for f in files {
        if is_hard_denied(&f) || is_reparse_or_symlink(&f) {
            return false;
        }
        if fs::remove_file(&f).is_err() {
            return false;
        }
    }
    for d in dirs.into_iter().rev() {
        let _ = fs::remove_dir(&d);
    }
    fs::remove_dir(target).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    fn temp_home() -> PathBuf {
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("aegis-gc-test-{}-{id}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn hard_denylist_blocks_credentials_configs_and_nested_subtrees() {
        let home = temp_home();
        let debug_dir = home.join(".claude").join("debug");
        let poisoned = debug_dir.join("session-with-secret");
        fs::create_dir_all(&poisoned).unwrap();
        fs::write(poisoned.join("trace.log"), "safe log").unwrap();
        fs::write(poisoned.join(".env"), "SECRET=1").unwrap();

        assert!(is_hard_denied(&poisoned.join(".env")));
        assert!(is_hard_denied(&home.join("AGENTS.md")));
        assert!(is_hard_denied(&home.join("auth.json")));
        assert!(is_hard_denied(&home.join("state.sqlite")));
        assert!(has_nested_hard_denied(&poisoned));

        let opts = GcOptions {
            home_dir: home.clone(),
            workspace_roots: vec![],
            min_age_minutes: 0,
            stage2_min_age_days: 30,
            include_stage2: false,
            active_window_secs: 0,
            check_running_processes: false,
            use_recycle_bin: false,
        };
        let plan = plan_gc(&opts);
        assert!(plan.candidates.is_empty());
        assert!(plan.protected_skips >= 1);
        assert!(poisoned.join(".env").is_file());

        let _ = fs::remove_dir_all(home);
    }

    #[test]
    fn active_session_blocks_apply_fail_closed() {
        let home = temp_home();
        let proj = home.join(".claude").join("projects").join("demo");
        fs::create_dir_all(&proj).unwrap();
        fs::write(proj.join("recent.jsonl"), "active").unwrap();

        let debug = home.join(".claude").join("debug");
        fs::create_dir_all(&debug).unwrap();
        fs::write(debug.join("old.log"), "reclaimable").unwrap();

        let opts = GcOptions {
            home_dir: home.clone(),
            workspace_roots: vec![],
            min_age_minutes: 0,
            stage2_min_age_days: 30,
            include_stage2: false,
            active_window_secs: 600,
            check_running_processes: false,
            use_recycle_bin: false,
        };
        let result = apply_gc(&opts);
        assert_eq!(result.status, "skipped_busy");
        assert!(result.busy.is_busy);
        assert_eq!(result.reclaimed_items, 0);
        assert!(debug.join("old.log").is_file());

        let _ = fs::remove_dir_all(home);
    }

    #[test]
    fn clean_idle_cache_is_planned_and_reclaimed_safely() {
        let home = temp_home();
        let debug = home.join(".claude").join("debug");
        fs::create_dir_all(&debug).unwrap();
        let stale = debug.join("stale.log");
        fs::write(&stale, "0123456789").unwrap();

        let opts = GcOptions {
            home_dir: home.clone(),
            workspace_roots: vec![],
            min_age_minutes: 0,
            stage2_min_age_days: 30,
            include_stage2: false,
            active_window_secs: 0,
            check_running_processes: false,
            use_recycle_bin: false,
        };
        let plan = plan_gc(&opts);
        assert!(!plan.busy.is_busy);
        assert_eq!(plan.candidates.len(), 1);
        assert_eq!(plan.stage1_bytes, 10);

        let result = apply_gc(&opts);
        assert_eq!(result.status, "applied");
        assert_eq!(result.reclaimed_items, 1);
        assert_eq!(result.reclaimed_bytes, 10);
        assert!(!stale.exists());

        let _ = fs::remove_dir_all(home);
    }

    #[cfg(windows)]
    #[test]
    fn junction_inside_temp_folder_is_detected_and_never_followed() {
        use std::process::Command;
        let home = temp_home();
        let outside = home.join("protected-target");
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("keep.txt"), "precious").unwrap();

        let debug = home.join(".claude").join("debug");
        fs::create_dir_all(&debug).unwrap();
        let junc = debug.join("link-to-outside");
        let status = Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(&junc)
            .arg(&outside)
            .status()
            .unwrap();
        assert!(status.success());

        assert!(is_reparse_or_symlink(&junc));
        assert!(has_nested_hard_denied(&junc));

        let opts = GcOptions {
            home_dir: home.clone(),
            workspace_roots: vec![],
            min_age_minutes: 0,
            stage2_min_age_days: 30,
            include_stage2: false,
            active_window_secs: 0,
            check_running_processes: false,
            use_recycle_bin: false,
        };
        let result = apply_gc(&opts);
        assert_eq!(result.reclaimed_items, 0);
        assert!(outside.join("keep.txt").is_file());

        // Remove junction directory entry itself cleanly
        let _ = fs::remove_dir(&junc);
        let _ = fs::remove_dir_all(home);
    }

    #[test]
    fn hard_denylist_blocks_parent_dir_and_extra_credentials() {
        assert!(is_hard_denied(Path::new("cache/../secret")));
        assert!(is_hard_denied(Path::new("cache/credentials.json")));
        assert!(is_hard_denied(Path::new("cache/cert.p12")));
        assert!(is_hard_denied(Path::new("cache/cert.pfx")));
    }

    #[test]
    fn wal_lock_file_triggers_fail_closed_busy() {
        let dir = std::env::temp_dir().join(format!("aegis-gc-wal-{}", std::process::id()));
        let shared = dir.join("OpenBot").join("Shared");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&shared).unwrap();
        fs::write(shared.join("herdr_worker_locks.db-wal"), b"active").unwrap();
        let opts = GcOptions {
            home_dir: dir.clone(),
            workspace_roots: Vec::new(),
            min_age_minutes: 60,
            stage2_min_age_days: 30,
            active_window_secs: 300,
            include_stage2: false,
            check_running_processes: false,
            use_recycle_bin: false,
        };
        let busy = check_busy_state(&opts);
        assert!(busy.is_busy);
        let _ = fs::remove_dir_all(&dir);
    }

    // --- Round 2 (B-6): Allowlist, Credential, Lock & Nested Junction Invariant Tests ---

    #[test]
    fn dry_run_and_apply_never_touch_non_allowlisted_or_credential_files() {
        let home = temp_home();

        // Non-allowlisted user data
        let docs = home.join("Documents");
        fs::create_dir_all(&docs).unwrap();
        fs::write(docs.join("important.txt"), "keep-me").unwrap();
        fs::create_dir_all(home.join(".codex")).unwrap();
        fs::write(home.join(".codex").join("config.toml"), "model = \"o3\"").unwrap();

        // Credential & browser login files placed INSIDE allowlisted cache dir
        let debug = home.join(".claude").join("debug");
        fs::create_dir_all(&debug).unwrap();
        let protected_names = [
            "auth.json",
            ".credentials.json",
            "oauth_creds.json",
            "id_rsa",
            "id_ed25519",
            "Cookies",
            "key4.db",
            ".env",
            "cert.pem",
            "priv.key",
        ];
        for name in protected_names {
            fs::write(debug.join(name), "SECRET_CREDENTIAL").unwrap();
        }
        // Plus one safe reclaimable cache log
        let safe_log = debug.join("old-trace.log");
        fs::write(&safe_log, "reclaimable-bytes").unwrap();

        let opts = GcOptions {
            home_dir: home.clone(),
            workspace_roots: vec![],
            min_age_minutes: 0,
            stage2_min_age_days: 30,
            include_stage2: false,
            active_window_secs: 0,
            check_running_processes: false,
            use_recycle_bin: false,
        };

        // Dry-run plan must ONLY list safe_log and skip all protected files
        let plan = plan_gc(&opts);
        assert_eq!(plan.candidates.len(), 1);
        assert_eq!(plan.candidates[0].path, safe_log);
        assert!(plan.protected_skips >= protected_names.len());

        // Apply must ONLY delete safe_log and preserve all non-allowlisted + credential files
        let res = apply_gc(&opts);
        assert_eq!(res.status, "applied");
        assert_eq!(res.reclaimed_items, 1);
        assert!(!safe_log.exists());
        assert!(docs.join("important.txt").is_file());
        assert!(home.join(".codex").join("config.toml").is_file());
        for name in protected_names {
            assert!(
                debug.join(name).is_file(),
                "protected credential file {name} must never be deleted"
            );
        }

        // Saturating arithmetic: extreme u64::MAX ages must not panic
        let extreme_opts = GcOptions {
            min_age_minutes: u64::MAX,
            stage2_min_age_days: u64::MAX,
            ..opts
        };
        let extreme_plan = plan_gc(&extreme_opts);
        assert!(extreme_plan.candidates.is_empty());

        let _ = fs::remove_dir_all(home);
    }

    #[cfg(windows)]
    #[test]
    fn nested_windows_junction_is_blocked_in_both_dry_run_and_apply() {
        use std::process::Command;
        let home = temp_home();
        let outside = home.join("vault-outside");
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("secret.txt"), "do-not-delete").unwrap();

        let nested_parent = home.join(".claude").join("debug").join("nested-run");
        fs::create_dir_all(&nested_parent).unwrap();
        fs::write(nested_parent.join("normal.log"), "temp").unwrap();
        let junc = nested_parent.join("sub-junction");
        let status = Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(&junc)
            .arg(&outside)
            .status()
            .unwrap();
        assert!(status.success());

        let opts = GcOptions {
            home_dir: home.clone(),
            workspace_roots: vec![],
            min_age_minutes: 0,
            stage2_min_age_days: 30,
            include_stage2: false,
            active_window_secs: 0,
            check_running_processes: false,
            use_recycle_bin: false,
        };

        let plan = plan_gc(&opts);
        assert!(plan.candidates.is_empty(), "nested junction must disqualify entire candidate in dry-run");
        assert!(plan.protected_skips >= 1);

        let res = apply_gc(&opts);
        assert_eq!(res.reclaimed_items, 0);
        assert!(outside.join("secret.txt").is_file(), "junction target must remain untouched");

        let _ = fs::remove_dir(&junc);
        let _ = fs::remove_dir_all(home);
    }
}
