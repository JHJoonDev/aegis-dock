//! Fail-closed, redacted Git pre-push secret, PII, and policy guard.
//!
//! Security invariant: matched secrets, personal emails, local paths, and offending
//! file names are NEVER printed or returned in findings — only `(commit, location, rule_ids)`.

#![warn(missing_docs)]

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Command;

const MAX_CONFIG_FILE_BYTES: u64 = 2 * 1024 * 1024;
const MAX_HOOK_FILE_BYTES: u64 = 1024 * 1024;

fn safe_prefix_chars(s: &str, max_chars: usize) -> String {
    s.chars().take(max_chars).collect()
}

fn safe_prefix_bytes(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = 0usize;
    for (idx, ch) in s.char_indices() {
        let next = idx + ch.len_utf8();
        if next > max_bytes {
            break;
        }
        end = next;
    }
    &s[..end]
}

fn read_text_bounded(path: &Path, max_bytes: u64) -> Result<String, String> {
    let meta = fs::metadata(path).map_err(|e| format!("stat {}: {e}", path.display()))?;
    if meta.len() > max_bytes {
        return Err(format!("file exceeds {max_bytes}-byte safety cap"));
    }
    let file = fs::File::open(path).map_err(|e| format!("open: {e}"))?;
    let mut buf = Vec::with_capacity((meta.len() as usize).min(64 * 1024));
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| format!("read: {e}"))?;
    if (buf.len() as u64) > max_bytes {
        return Err(format!("file exceeds {max_bytes}-byte safety cap"));
    }
    Ok(String::from_utf8_lossy(&buf)
        .trim_start_matches('\u{feff}')
        .to_owned())
}

const AEGIS_HOOK_MARKER: &str = "# aegis-gitguard managed wrapper";
const LEGACY_SANITIZER_MARKER: &str = "# git-sanitizer managed wrapper";

/// Protection status of a monitored local Git repository.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HookState {
    /// Armed with AegisDock's native `aegis-gitguard` wrapper.
    ArmedAegis,
    /// Armed with legacy `git-sanitizer` wrapper.
    ArmedLegacy,
    /// Repository uses a custom `core.hooksPath` (never clobbered automatically).
    CustomHooksPath,
    /// Has an unmanaged custom `pre-push` hook (can be wrapped non-destructively).
    UnmanagedHook,
    /// No `pre-push` guard installed.
    Unarmed,
    /// Path is not a readable Git repository.
    NotARepo,
}

/// Summary of one monitored Git repository for HUD and Settings UI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepoGuardStatus {
    /// Repository directory path.
    pub path: PathBuf,
    /// Short repository folder name.
    pub name: String,
    /// Current hook protection state.
    pub state: HookState,
    /// Whether push protection is active (`ArmedAegis` or `ArmedLegacy`).
    pub protected: bool,
    /// Optional informational note (never includes secrets).
    pub note: String,
}

/// Result of arming or disarming a repository's `pre-push` hook.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArmResult {
    /// Target repository path.
    pub repo: PathBuf,
    /// Resulting hook state.
    pub state: HookState,
    /// Whether any file was modified (false on dry-run).
    pub changed: bool,
    /// Whether an existing custom `pre-push` hook was preserved as `pre-push.sanitizer-original`.
    pub preserved_original: bool,
    /// Human-readable status summary.
    pub message: String,
}

/// One redacted finding group (never includes matched content or filename).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct RedactedFinding {
    /// Abbreviated 12-char commit OID.
    pub commit: String,
    /// Inspection stage (`tip-path`, `metadata`, `changed-path`, `blob`).
    pub location: String,
    /// Comma-separated sorted rule IDs.
    pub categories: String,
}

/// Aggregate result of scanning outgoing commits.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanReport {
    /// Number of unique commits inspected.
    pub checked_commits: usize,
    /// Redacted finding groups (empty means clean).
    pub findings: Vec<RedactedFinding>,
}

impl ScanReport {
    /// Return `true` when zero findings were detected.
    pub fn is_clean(&self) -> bool {
        self.findings.is_empty()
    }
}

fn default_true() -> bool {
    true
}

/// Optional repository-local `.sanitize.json` ruleset.
#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct SanitizePolicy {
    /// Case-insensitive path substrings to block.
    pub forbidden_paths: Vec<String>,
    /// Case-insensitive literal phrases to block.
    pub forbidden_phrases: Vec<String>,
    /// Path substrings where upstream license emails are exempt.
    pub email_exempt_paths: Vec<String>,
    /// Block paid Gemini image/video media API misuse (`GEMINI_MEDIA_API_FORBIDDEN`).
    #[serde(default = "default_true")]
    pub block_billing_media_api: bool,
    /// Block accidental staging of large AI model weights (`.gguf`, `.safetensors`, `.onnx`, `.pt`, `.pth`, `.tflite`, `.task`).
    #[serde(default = "default_true")]
    pub block_model_weights: bool,
}

impl Default for SanitizePolicy {
    fn default() -> Self {
        Self {
            forbidden_paths: Vec::new(),
            forbidden_phrases: Vec::new(),
            email_exempt_paths: Vec::new(),
            block_billing_media_api: true,
            block_model_weights: true,
        }
    }
}

/// Redacted summary of the most recent `aegis-gitguard` push block event (zero secrets/paths).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LastBlockEvent {
    /// Unix epoch timestamp in seconds when the push was blocked.
    pub timestamp_secs: u64,
    /// Short repository folder name (never a full personal local path).
    pub repo_name: String,
    /// Total number of redacted finding groups that triggered the block.
    pub finding_count: usize,
    /// Sorted, deduplicated rule categories (e.g. `["gemini-media-api", "secret"]`).
    pub categories: Vec<String>,
}

/// Return the default `%APPDATA%\AegisDock\last-block.json` path for recent block notifications.
pub fn default_last_block_path() -> PathBuf {
    let base = std::env::var_os("APPDATA")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            std::env::var_os("USERPROFILE")
                .or_else(|| std::env::var_os("HOME"))
                .map(PathBuf::from)
                .unwrap_or_default()
                .join(".config")
        });
    base.join("AegisDock").join("last-block.json")
}

/// Persist a redacted [`LastBlockEvent`] atomically so the Shield HUD can display a toast.
pub fn record_last_block(path: &Path, event: &LastBlockEvent) -> Result<(), String> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent).map_err(|e| format!("create last-block dir: {e}"))?;
    }
    let payload =
        serde_json::to_string_pretty(event).map_err(|e| format!("encode last-block: {e}"))?;
    let tmp = path.with_extension(format!("json.{}.tmp", std::process::id()));
    fs::write(&tmp, payload).map_err(|e| format!("write temp last-block: {e}"))?;
    fs::rename(&tmp, path).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        format!("replace last-block: {e}")
    })
}

/// Read the most recently recorded [`LastBlockEvent`], returning `None` if absent or malformed.
pub fn read_last_block(path: &Path) -> Option<LastBlockEvent> {
    let text = read_text_bounded(path, MAX_HOOK_FILE_BYTES).ok()?;
    serde_json::from_str(&text).ok()
}

impl SanitizePolicy {
    /// Load `.sanitize.json` from `repo` if present.
    pub fn load_from_repo(repo: &Path) -> Result<Self, String> {
        let path = repo.join(".sanitize.json");
        if !path.is_file() {
            return Ok(Self::default());
        }
        let text = read_text_bounded(&path, MAX_CONFIG_FILE_BYTES)
            .map_err(|e| format!("read .sanitize.json: {e}"))?;
        serde_json::from_str(&text).map_err(|e| format!("parse .sanitize.json: {e}"))
    }
}

fn run_git(repo: &Path, args: &[&str]) -> Result<Vec<u8>, String> {
    let output = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(args)
        .env("GIT_NO_REPLACE_OBJECTS", "1")
        .env("GIT_NO_LAZY_FETCH", "1")
        .output()
        .map_err(|e| format!("spawn git: {e}"))?;
    if !output.status.success() {
        return Err(format!("git {} failed", args.first().copied().unwrap_or("")));
    }
    Ok(output.stdout)
}

/// Inspect a repository's current `pre-push` guard state (read-only).
pub fn inspect_repo(repo: &Path) -> RepoGuardStatus {
    let name = repo
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("repo")
        .to_owned();
    let git_dir = match run_git(repo, &["rev-parse", "--git-dir"]) {
        Ok(out) => {
            let rel = String::from_utf8_lossy(&out).trim().to_owned();
            let p = PathBuf::from(&rel);
            if p.is_absolute() {
                p
            } else {
                repo.join(p)
            }
        }
        Err(_) => {
            return RepoGuardStatus {
                path: repo.to_path_buf(),
                name,
                state: HookState::NotARepo,
                protected: false,
                note: "Not a valid Git repository".into(),
            };
        }
    };

    if let Ok(hp) = run_git(repo, &["config", "--get", "core.hooksPath"]) {
        let custom = String::from_utf8_lossy(&hp).trim().to_owned();
        if !custom.is_empty() {
            return RepoGuardStatus {
                path: repo.to_path_buf(),
                name,
                state: HookState::CustomHooksPath,
                protected: false,
                note: "Custom core.hooksPath configured (preserved)".into(),
            };
        }
    }

    let hook = git_dir.join("hooks").join("pre-push");
    if !hook.is_file() {
        return RepoGuardStatus {
            path: repo.to_path_buf(),
            name,
            state: HookState::Unarmed,
            protected: false,
            note: "No pre-push guard installed".into(),
        };
    }

    let content = read_text_bounded(&hook, MAX_HOOK_FILE_BYTES).unwrap_or_default();
    if content.contains(AEGIS_HOOK_MARKER) {
        RepoGuardStatus {
            path: repo.to_path_buf(),
            name,
            state: HookState::ArmedAegis,
            protected: true,
            note: "Protected by aegis-gitguard".into(),
        }
    } else if content.contains(LEGACY_SANITIZER_MARKER) {
        RepoGuardStatus {
            path: repo.to_path_buf(),
            name,
            state: HookState::ArmedLegacy,
            protected: true,
            note: "Protected by git-sanitizer wrapper".into(),
        }
    } else {
        RepoGuardStatus {
            path: repo.to_path_buf(),
            name,
            state: HookState::UnmanagedHook,
            protected: false,
            note: "Existing custom pre-push hook (can be chained safely)".into(),
        }
    }
}

/// Non-destructively install `aegis-gitguard` as the repository's `pre-push` hook.
///
/// Preserves any existing unmanaged hook as `pre-push.sanitizer-original` and refuses
/// to overwrite a custom `core.hooksPath`.
pub fn arm_repo(repo: &Path, aegis_exe: &Path, dry_run: bool) -> Result<ArmResult, String> {
    let status = inspect_repo(repo);
    match status.state {
        HookState::NotARepo => return Err("Target is not a Git repository.".into()),
        HookState::CustomHooksPath => {
            return Err("Refusing to overwrite custom core.hooksPath.".into());
        }
        HookState::ArmedAegis => {
            return Ok(ArmResult {
                repo: repo.to_path_buf(),
                state: HookState::ArmedAegis,
                changed: false,
                preserved_original: false,
                message: "Already armed with aegis-gitguard.".into(),
            });
        }
        _ => {}
    }

    let git_dir_out = run_git(repo, &["rev-parse", "--git-dir"])?;
    let rel = String::from_utf8_lossy(&git_dir_out).trim().to_owned();
    let git_dir = if Path::new(&rel).is_absolute() {
        PathBuf::from(rel)
    } else {
        repo.join(rel)
    };
    let hooks_dir = git_dir.join("hooks");
    let hook_path = hooks_dir.join("pre-push");
    let orig_path = hooks_dir.join("pre-push.sanitizer-original");
    if status.state == HookState::UnmanagedHook && orig_path.exists() {
        return Err(
            "Refusing to overwrite existing unmanaged pre-push hook because pre-push.sanitizer-original already exists."
                .into(),
        );
    }
    let preserve = status.state == HookState::UnmanagedHook && !orig_path.exists();

    if dry_run {
        return Ok(ArmResult {
            repo: repo.to_path_buf(),
            state: HookState::ArmedAegis,
            changed: false,
            preserved_original: preserve,
            message: if preserve {
                "Dry-run: will chain existing pre-push hook and install aegis-gitguard.".into()
            } else {
                "Dry-run: will install aegis-gitguard pre-push wrapper.".into()
            },
        });
    }

    fs::create_dir_all(&hooks_dir).map_err(|e| format!("create hooks dir: {e}"))?;
    if preserve {
        fs::rename(&hook_path, &orig_path).map_err(|e| format!("preserve original hook: {e}"))?;
    }

    let exe_posix = aegis_exe
        .to_string_lossy()
        .replace('\\', "/")
        .replace('\'', "'\\''");
    let wrapper = format!(
        "#!/bin/sh\n\
         {AEGIS_HOOK_MARKER} v1\n\
         set -eu\n\
         hook_dir=$(CDPATH= cd -- \"$(dirname -- \"$0\")\" && pwd)\n\
         input=$(mktemp \"${{TMPDIR:-/tmp}}/aegis-gitguard.XXXXXX\") || exit 1\n\
         trap 'rm -f \"$input\"' EXIT HUP INT TERM\n\
         cat > \"$input\"\n\
         '{exe_posix}' git-guard --repo . --hook \"$@\" < \"$input\" || exit $?\n\
         if [ -f \"$hook_dir/pre-push.sanitizer-original\" ]; then\n\
             \"$hook_dir/pre-push.sanitizer-original\" \"$@\" < \"$input\"\n\
         fi\n"
    );
    fs::write(&hook_path, wrapper).map_err(|e| format!("write pre-push hook: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&hook_path, fs::Permissions::from_mode(0o755));
    }

    Ok(ArmResult {
        repo: repo.to_path_buf(),
        state: HookState::ArmedAegis,
        changed: true,
        preserved_original: preserve,
        message: "Armed with aegis-gitguard pre-push wrapper.".into(),
    })
}

/// Remove an `aegis-gitguard` wrapper and restore `pre-push.sanitizer-original` if present.
pub fn disarm_repo(repo: &Path, dry_run: bool) -> Result<ArmResult, String> {
    let status = inspect_repo(repo);
    if status.state != HookState::ArmedAegis {
        return Ok(ArmResult {
            repo: repo.to_path_buf(),
            state: status.state,
            changed: false,
            preserved_original: false,
            message: "Repository is not armed with aegis-gitguard.".into(),
        });
    }
    let git_dir_out = run_git(repo, &["rev-parse", "--git-dir"])?;
    let rel = String::from_utf8_lossy(&git_dir_out).trim().to_owned();
    let git_dir = if Path::new(&rel).is_absolute() {
        PathBuf::from(rel)
    } else {
        repo.join(rel)
    };
    let hook_path = git_dir.join("hooks").join("pre-push");
    let orig_path = git_dir.join("hooks").join("pre-push.sanitizer-original");
    let has_orig = orig_path.is_file();

    if dry_run {
        return Ok(ArmResult {
            repo: repo.to_path_buf(),
            state: if has_orig {
                HookState::UnmanagedHook
            } else {
                HookState::Unarmed
            },
            changed: false,
            preserved_original: has_orig,
            message: "Dry-run: will remove aegis-gitguard wrapper.".into(),
        });
    }

    fs::remove_file(&hook_path).map_err(|e| format!("remove pre-push: {e}"))?;
    if has_orig {
        fs::rename(&orig_path, &hook_path).map_err(|e| format!("restore original hook: {e}"))?;
    }
    Ok(ArmResult {
        repo: repo.to_path_buf(),
        state: if has_orig {
            HookState::UnmanagedHook
        } else {
            HookState::Unarmed
        },
        changed: true,
        preserved_original: has_orig,
        message: "Disarmed aegis-gitguard wrapper.".into(),
    })
}

/// Inspect a repository path for blocked file types (`.env*`, credentials, model binaries).
pub fn inspect_path_rules(path: &str, policy: &SanitizePolicy) -> BTreeSet<&'static str> {
    let mut hits = inspect_text_rules(path, policy);
    let lower = path.trim().replace('\\', "/").to_ascii_lowercase();
    for segment in lower.split('/') {
        if (segment == ".env" || segment.starts_with(".env."))
            && !matches!(segment, ".env.example" | ".env.sample" | ".env.template")
        {
            hits.insert("env-file");
        }
        if matches!(
            segment,
            "auth.json" | ".credentials.json" | "oauth_creds.json" | "id_rsa" | "id_ed25519"
        ) {
            hits.insert("credential-file");
        }
    }
    if let Some(ext) = Path::new(&lower).extension().and_then(|e| e.to_str()) {
        if matches!(ext, "pem" | "key" | "reg") {
            hits.insert("credential-file");
        }
        if policy.block_model_weights
            && matches!(
                ext,
                "tflite" | "task" | "gguf" | "onnx" | "safetensors" | "pt" | "pth"
            )
        {
            hits.insert("model-binary");
        }
    }
    for fp in &policy.forbidden_paths {
        if !fp.is_empty() && lower.contains(&fp.to_ascii_lowercase()) {
            hits.insert("forbidden-path");
        }
    }
    hits
}

/// Scan arbitrary UTF-8 content for local paths, personal emails, secrets, and policy rules.
pub fn inspect_text_rules(text: &str, policy: &SanitizePolicy) -> BTreeSet<&'static str> {
    let mut hits = BTreeSet::new();
    let normalized = collapse_backslashes(text);
    if contains_local_profile_path(&normalized) {
        hits.insert("local-path");
    }
    if contains_personal_email(text) {
        hits.insert("email");
    }
    if contains_secret_token(text) {
        hits.insert("secret");
    }
    if policy.block_billing_media_api && contains_forbidden_gemini_media_api(text) {
        hits.insert("gemini-media-api");
    }
    let lower = text.to_ascii_lowercase();
    for phrase in &policy.forbidden_phrases {
        if !phrase.is_empty() && lower.contains(&phrase.to_ascii_lowercase()) {
            hits.insert("forbidden-phrase");
        }
    }
    hits
}

fn collapse_backslashes(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut prev_bs = false;
    for ch in input.chars() {
        if ch == '\\' {
            if !prev_bs {
                out.push('\\');
                prev_bs = true;
            }
        } else {
            out.push(ch);
            prev_bs = false;
        }
    }
    out
}

fn contains_local_profile_path(text: &str) -> bool {
    let bytes = text.as_bytes();
    let lower = text.to_ascii_lowercase();
    let lb = lower.as_bytes();
    for i in 0..lb.len() {
        // Windows `<drive>:\users\<name>` or `<drive>:/users/<name>`
        if i + 9 <= lb.len()
            && lb[i].is_ascii_alphabetic()
            && lb[i + 1] == b':'
            && (lb[i + 2] == b'\\' || lb[i + 2] == b'/')
            && (i == 0 || !lb[i - 1].is_ascii_alphanumeric())
            && lb[i + 3..].starts_with(b"users")
        {
            let after_users = i + 8;
            if after_users + 1 < lb.len()
                && (lb[after_users] == b'\\' || lb[after_users] == b'/')
                && is_path_segment_char(bytes[after_users + 1])
            {
                return true;
            }
        }
        // MSYS/WSL POSIX drive-letter user profile prefix
        if i + 10 <= lb.len()
            && lb[i] == b'/'
            && lb[i + 1].is_ascii_alphabetic()
            && lb[i + 2] == b'/'
            && lb[i + 3..].starts_with(b"users/")
            && i + 9 < lb.len()
            && is_path_segment_char(bytes[i + 9])
        {
            return true;
        }
    }
    false
}

fn is_path_segment_char(b: u8) -> bool {
    !matches!(b, b' ' | b'\t' | b'\r' | b'\n' | b'"' | b'\'' | b'<' | b'>' | b'\\' | b'/')
}

fn contains_personal_email(text: &str) -> bool {
    let bytes = text.as_bytes();
    for (idx, &b) in bytes.iter().enumerate() {
        if b != b'@' || idx == 0 || idx + 3 >= bytes.len() {
            continue;
        }
        let mut start = idx;
        while start > 0 && is_email_local(bytes[start - 1]) {
            start -= 1;
        }
        let mut end = idx + 1;
        while end < bytes.len() && is_email_domain(bytes[end]) {
            end += 1;
        }
        if start == idx || end <= idx + 3 {
            continue;
        }
        let (Some(local_raw), Some(domain_raw)) = (text.get(start..idx), text.get(idx + 1..end))
        else {
            continue;
        };
        let local = local_raw.to_ascii_lowercase();
        let domain = domain_raw.trim_end_matches('.').to_ascii_lowercase();
        let Some((_, tld)) = domain.rsplit_once('.') else {
            continue;
        };
        if tld.len() < 2 || !tld.bytes().all(|c| c.is_ascii_alphabetic()) {
            continue;
        }
        if matches!(local.as_str(), "noreply" | "no-reply")
            || domain.ends_with(".noreply.github.com")
            || matches!(
                domain.as_str(),
                "example.com" | "example.org" | "example.net" | "example.invalid"
            )
            || domain.ends_with(".invalid")
        {
            continue;
        }
        return true;
    }
    false
}

fn is_email_local(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'%' | b'+' | b'-')
}

fn is_email_domain(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-')
}

fn is_plausible_secret_value(inner: &str) -> bool {
    if inner.len() < 16 {
        return false;
    }
    let upper = inner.to_ascii_uppercase();
    if inner.contains("${")
        || upper.contains("YOUR_")
        || upper.contains("EXAMPLE")
        || upper.contains("PLACEHOLDER")
        || upper.contains("DUMMY")
        || upper.contains("REDACTED")
        || upper.contains("CHANGEME")
    {
        return false;
    }
    let has_alpha = inner.bytes().any(|b| b.is_ascii_alphabetic());
    let has_digit = inner.bytes().any(|b| b.is_ascii_digit());
    has_alpha
        && has_digit
        && inner.bytes().all(|b| {
            b.is_ascii_graphic()
                && !matches!(
                    b,
                    b'"' | b'\'' | b'<' | b'>' | b'`' | b'(' | b')' | b'{' | b'}' | b'[' | b']' | b';' | b','
                )
        })
}

fn contains_secret_token(text: &str) -> bool {
    if text.contains(concat!("-----BE", "GIN "))
        && (text.contains(concat!("PRIVATE ", "KEY-----"))
            || text.contains(concat!("PGP PRIVATE ", "KEY BLOCK-----")))
    {
        return true;
    }
    let prefixes: &[(&str, usize)] = &[
        (concat!("gh", "p_"), 20),
        (concat!("gh", "o_"), 20),
        (concat!("gh", "u_"), 20),
        (concat!("gh", "s_"), 20),
        (concat!("gh", "r_"), 20),
        (concat!("github_", "pat_"), 20),
        (concat!("sk-", "proj-"), 20),
        (concat!("sk-", "ant-"), 20),
        (concat!("sk_", "live_"), 16),
        (concat!("sk", "-"), 24),
        (concat!("AI", "za"), 20),
        (concat!("hf", "_"), 20),
        (concat!("npm", "_"), 20),
        (concat!("xox", "b-"), 15),
        (concat!("xox", "p-"), 15),
        (concat!("xox", "a-"), 15),
        (concat!("xox", "r-"), 15),
        (concat!("xox", "s-"), 15),
    ];
    for &(prefix, min_len) in prefixes {
        if has_token_prefix(text, prefix, min_len) {
            return true;
        }
    }
    // AWS access key ID: AKIA / ASIA + 16 uppercase alnum
    let bytes = text.as_bytes();
    for aws_prefix in [concat!("AK", "IA"), concat!("AS", "IA")] {
        for (idx, _) in text.match_indices(aws_prefix) {
            let before_ok = idx == 0 || !bytes[idx - 1].is_ascii_alphanumeric();
            let Some(after) = bytes.get(idx + 4..) else {
                continue;
            };
            if before_ok
                && after.len() >= 16
                && after[..16]
                    .iter()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
                && (after.len() == 16 || !after[16].is_ascii_alphanumeric())
            {
                return true;
            }
        }
    }
    // Quoted or unquoted secret key/value assignment (bounded 256-byte value scan for O(n) worst-case)
    let lower = text.to_ascii_lowercase();
    for key in [
        "api_key",
        "api-key",
        "access_token",
        "auth_token",
        "client_secret",
        "secret_key",
    ] {
        for (idx, _) in lower.match_indices(key) {
            let Some(tail) = text.get(idx + key.len()..) else {
                continue;
            };
            let trimmed = tail.trim_start_matches(['"', '\'', ' ', '\t']);
            if let Some(after_sep) = trimmed.strip_prefix('=').or_else(|| trimmed.strip_prefix(':'))
            {
                let val = safe_prefix_bytes(after_sep.trim_start_matches([' ', '\t']), 256);
                if let Some(quote) = val.bytes().next().filter(|&b| b == b'"' || b == b'\'') {
                    if let Some(rest) = val.get(1..) {
                        if let Some(end) = rest.find(quote as char) {
                            if let Some(inner) = rest.get(..end) {
                                if is_plausible_secret_value(inner) {
                                    return true;
                                }
                            }
                        }
                    }
                } else {
                    let end = val
                        .find(|c: char| c.is_whitespace() || matches!(c, '#' | ';' | ',' | ')' | '}'))
                        .unwrap_or(val.len());
                    if let Some(inner) = val.get(..end) {
                        if is_plausible_secret_value(inner) {
                            return true;
                        }
                    }
                }
            }
        }
    }
    false
}

fn has_token_prefix(text: &str, prefix: &str, min_tail: usize) -> bool {
    let bytes = text.as_bytes();
    for (idx, _) in text.match_indices(prefix) {
        let before_ok = idx == 0 || !bytes[idx - 1].is_ascii_alphanumeric();
        let tail = &bytes[idx + prefix.len()..];
        let count = tail
            .iter()
            .take_while(|b| b.is_ascii_alphanumeric() || **b == b'_' || **b == b'-')
            .count();
        if before_ok && count >= min_tail {
            return true;
        }
    }
    false
}

/// Detect Gemini image/video REST or SDK API generation misuse (`GEMINI_MEDIA_API_FORBIDDEN`),
/// while permitting audio-only TTS usage.
fn contains_forbidden_gemini_media_api(text: &str) -> bool {
    let lower = text
        .to_ascii_lowercase()
        .replace("\\/", "/")
        .replace("%2f", "/")
        .replace("%20", " ");
    let compact: String = lower.split_whitespace().collect::<Vec<_>>().join(" ");
    let has_gemini_ref = compact.contains(concat!("generativelanguage.", "googleapis.com"))
        || compact.contains(concat!("aiplatform.", "googleapis.com"))
        || compact.contains(concat!("google.", "genai"))
        || compact.contains(concat!("google-", "genai"))
        || compact.contains(concat!("@google/", "genai"))
        || compact.contains(concat!("google-", "generativeai"))
        || compact.contains(concat!("google.", "generativeai"))
        || compact.contains(concat!("from google import ", "genai"))
        || compact.contains(concat!("gemini_", "api_key"))
        || compact.contains(concat!("google_", "api_key"))
        || compact.contains(concat!("gemini_tts_only_", "api_key"));
    if !has_gemini_ref {
        return false;
    }
    let media_signals = [
        concat!("generate_", "images"),
        concat!("generate", "images"),
        concat!("generate_", "videos"),
        concat!("generate", "videos"),
        concat!("ima", "gen-"),
        concat!("ve", "o-"),
        concat!("nano-", "banana"),
        concat!("nano_", "banana"),
        concat!("nano", "banana"),
        concat!("predict", "longrunning"),
        "\"image\"",
        "'image'",
        "\"video\"",
        "'video'",
        concat!("modality.", "image"),
        concat!("modality.", "video"),
        concat!("image/", "png"),
        concat!("image/", "jpeg"),
        concat!("image/", "jpg"),
        concat!("image/", "webp"),
        concat!("image_", "generation"),
        concat!("video_", "generation"),
    ];
    let has_media_call = media_signals.iter().any(|sig| compact.contains(sig));
    let is_modality_media = compact.contains("response_modalities")
        && (compact.contains("image") || compact.contains("video"));
    has_media_call || is_modality_media
}

const MAX_BLOB_SCAN_BYTES: u64 = 16 * 1024 * 1024;
const MIN_PRINTABLE_RUN_BYTES: usize = 8;

/// Return `true` if `path` carries a known binary media/font/audio extension.
/// Never used alone to skip scanning; always paired with [`has_verified_media_magic`].
fn is_binary_media_asset_path(path: &str) -> bool {
    let lower = path.trim().replace('\\', "/").to_ascii_lowercase();
    matches!(
        Path::new(&lower).extension().and_then(|e| e.to_str()),
        Some(
            "mp4"
                | "gif"
                | "png"
                | "jpg"
                | "jpeg"
                | "webp"
                | "ico"
                | "webm"
                | "mov"
                | "avif"
                | "woff"
                | "woff2"
                | "ttf"
                | "otf"
                | "wav"
                | "mp3"
                | "ogg"
                | "flac"
        )
    )
}

/// Return `true` only when `raw` begins with a real binary media/font/audio magic signature.
/// Text files renamed to `.png`/`.gif`/`.mp4` fail this check and receive full text scanning.
fn has_verified_media_magic(raw: &[u8]) -> bool {
    // GIF87a / GIF89a
    if raw.starts_with(b"GIF87a") || raw.starts_with(b"GIF89a") {
        return true;
    }
    // PNG signature
    if raw.starts_with(&[0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]) {
        return true;
    }
    // ISO BMFF (MP4 / MOV / AVIF / M4V)
    if raw.len() >= 12 && &raw[4..8] == b"ftyp" {
        return true;
    }
    // RIFF container (WEBP / WAVE / AVI)
    if raw.len() >= 12
        && &raw[0..4] == b"RIFF"
        && matches!(&raw[8..12], b"WEBP" | b"WAVE" | b"AVI ")
    {
        return true;
    }
    // JPEG SOI + marker
    if raw.len() >= 3 && raw[0] == 0xFF && raw[1] == 0xD8 && raw[2] == 0xFF {
        return true;
    }
    // Windows ICO
    if raw.len() >= 6 && raw[..4] == [0x00, 0x00, 0x01, 0x00] {
        return true;
    }
    // WebM / Matroska (EBML), Ogg, FLAC, MP3 ID3, WOFF/WOFF2/OTF/TTF
    raw.starts_with(&[0x1A, 0x45, 0xDF, 0xA3])
        || raw.starts_with(b"OggS")
        || raw.starts_with(b"fLaC")
        || raw.starts_with(b"ID3")
        || raw.starts_with(b"wOFF")
        || raw.starts_with(b"wOF2")
        || raw.starts_with(b"OTTO")
        || raw.starts_with(&[0x00, 0x01, 0x00, 0x00])
}

/// Extract contiguous ASCII printable runs (including whitespace/newlines so multi-line PEM blocks
/// stay intact) of length `>= min_run` from binary blobs containing NUL bytes (`strings`-style).
fn extract_printable_runs(raw: &[u8], min_run: usize) -> String {
    let mut out = String::new();
    let mut start: Option<usize> = None;
    for (i, &b) in raw.iter().enumerate() {
        let printable = b.is_ascii_graphic() || matches!(b, b' ' | b'\t' | b'\r' | b'\n');
        if printable {
            if start.is_none() {
                start = Some(i);
            }
        } else if let Some(s) = start.take() {
            if i - s >= min_run {
                if !out.is_empty() {
                    out.push('\n');
                }
                if let Ok(run) = std::str::from_utf8(&raw[s..i]) {
                    out.push_str(run);
                }
            }
        }
    }
    if let Some(s) = start {
        if raw.len() - s >= min_run {
            if !out.is_empty() {
                out.push('\n');
            }
            if let Ok(run) = std::str::from_utf8(&raw[s..]) {
                out.push_str(run);
            }
        }
    }
    out
}

/// Decode UTF-8, UTF-16 (LE/BE BOM or alternating-NUL), or `strings`-style printable runs (`>= 8`
/// bytes) when a non-UTF-16 blob contains NUL bytes, so binary/SQLite/NUL-prefixed blobs never
/// evade secret or policy scanning.
fn decode_blob_text(raw: &[u8]) -> String {
    if raw.len() >= 2 && raw[0] == 0xFF && raw[1] == 0xFE {
        let units: Vec<u16> = raw[2..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c))
            .collect();
        return String::from_utf16_lossy(&units);
    }
    if raw.len() >= 2 && raw[0] == 0xFE && raw[1] == 0xFF {
        let units: Vec<u16> = raw[2..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_be_bytes(*c))
            .collect();
        return String::from_utf16_lossy(&units);
    }
    let sample_len = raw.len().min(512) & !1;
    if sample_len >= 8 {
        let pairs = sample_len / 2;
        let sample_chunks = raw[..sample_len].as_chunks::<2>().0;
        let odd_nuls = sample_chunks
            .iter()
            .filter(|c| c[0] != 0 && c[1] == 0)
            .count();
        if odd_nuls * 4 >= pairs * 3 {
            let units: Vec<u16> = raw
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| u16::from_le_bytes(*c))
                .collect();
            return String::from_utf16_lossy(&units);
        }
        let even_nuls = sample_chunks
            .iter()
            .filter(|c| c[0] == 0 && c[1] != 0)
            .count();
        if even_nuls * 4 >= pairs * 3 {
            let units: Vec<u16> = raw
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| u16::from_be_bytes(*c))
                .collect();
            return String::from_utf16_lossy(&units);
        }
    }
    if raw.contains(&0) {
        return extract_printable_runs(raw, MIN_PRINTABLE_RUN_BYTES);
    }
    String::from_utf8_lossy(raw).into_owned()
}

fn is_valid_oid(s: &str) -> bool {
    (40..=64).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn resolve_range(repo: &Path, expr: &str) -> Result<String, String> {
    let parts: Vec<&str> = expr.split("..").collect();
    if parts.len() > 2 || parts.iter().any(|p| p.is_empty() || p.starts_with('-')) {
        return Err("Invalid git commit range.".into());
    }
    let mut resolved = Vec::new();
    for part in parts {
        let out = run_git(repo, &["rev-parse", "--verify", &format!("{part}^{{commit}}")])?;
        let oid = String::from_utf8_lossy(&out).trim().to_owned();
        if !is_valid_oid(&oid) {
            return Err("Resolved object ID is invalid.".into());
        }
        resolved.push(oid);
    }
    Ok(resolved.join(".."))
}

fn list_tree(repo: &Path, commit: &str) -> Result<BTreeMap<String, (String, String)>, String> {
    let out = run_git(repo, &["ls-tree", "-r", "-z", commit])?;
    let mut map = BTreeMap::new();
    for entry in out.split(|&b| b == 0).filter(|s| !s.is_empty()) {
        let Some(tab) = entry.iter().position(|&b| b == b'\t') else {
            continue;
        };
        let meta = String::from_utf8_lossy(&entry[..tab]);
        let name = String::from_utf8_lossy(&entry[tab + 1..]).into_owned();
        let mut cols = meta.split_whitespace();
        let _mode = cols.next();
        let kind = cols.next().unwrap_or("").to_owned();
        let oid = cols.next().unwrap_or("").to_owned();
        map.insert(name, (kind, oid));
    }
    Ok(map)
}

fn scan_resolved_ranges(repo: &Path, ranges: &[String]) -> Result<ScanReport, String> {
    let shallow = run_git(repo, &["rev-parse", "--is-shallow-repository"])?;
    if String::from_utf8_lossy(&shallow).trim() == "true" {
        return Err("Shallow repository cannot prove complete outgoing history.".into());
    }
    let policy = SanitizePolicy::load_from_repo(repo)?;
    let mut finding_set = BTreeSet::new();
    let mut checked = BTreeSet::new();
    let mut blob_cache: HashMap<String, (BTreeSet<&'static str>, bool)> = HashMap::new();

    for spec in ranges {
        let head = spec.split("..").last().unwrap_or(spec);
        let rev_out = run_git(repo, &["rev-list", "--reverse", spec])?;
        let commits: Vec<String> = String::from_utf8_lossy(&rev_out)
            .lines()
            .filter(|l| !l.is_empty())
            .map(ToOwned::to_owned)
            .collect();
        if commits.is_empty() {
            continue;
        }
        for path in list_tree(repo, head)?.keys() {
            let hits = inspect_path_rules(path, &policy);
            if !hits.is_empty() {
                finding_set.insert(RedactedFinding {
                    commit: safe_prefix_chars(head, 12),
                    location: "tip-path".into(),
                    categories: hits.into_iter().collect::<Vec<_>>().join(","),
                });
            }
        }
        for commit in commits {
            if !checked.insert(commit.clone()) {
                continue;
            }
            let short = safe_prefix_chars(&commit, 12);
            let meta_out = run_git(
                repo,
                &["show", "-s", "--format=%B%n%an <%ae>%n%cn <%ce>", &commit],
            )?;
            let meta_hits = inspect_text_rules(&String::from_utf8_lossy(&meta_out), &policy);
            if !meta_hits.is_empty() {
                finding_set.insert(RedactedFinding {
                    commit: short.clone(),
                    location: "metadata".into(),
                    categories: meta_hits.into_iter().collect::<Vec<_>>().join(","),
                });
            }
            let changed_out = run_git(
                repo,
                &[
                    "diff-tree",
                    "--root",
                    "-m",
                    "-r",
                    "--no-commit-id",
                    "--name-only",
                    "-z",
                    "--diff-filter=ACMRT",
                    &commit,
                    "--",
                ],
            )?;
            let snapshot = list_tree(repo, &commit)?;
            for raw_path in changed_out.split(|&b| b == 0).filter(|s| !s.is_empty()) {
                let path = String::from_utf8_lossy(raw_path).into_owned();
                let path_hits = inspect_path_rules(&path, &policy);
                if !path_hits.is_empty() {
                    finding_set.insert(RedactedFinding {
                        commit: short.clone(),
                        location: "changed-path".into(),
                        categories: path_hits.into_iter().collect::<Vec<_>>().join(","),
                    });
                }
                let Some((kind, oid)) = snapshot.get(&path) else {
                    continue;
                };
                if kind != "blob" {
                    return Err("Changed submodule requires manual publication review.".into());
                }
                let (mut blob_hits, verified_media_magic) = if let Some(cached) = blob_cache.get(oid)
                {
                    cached.clone()
                } else {
                    let size_out = run_git(repo, &["cat-file", "-s", oid])?;
                    let blob_size: u64 = String::from_utf8_lossy(&size_out)
                        .trim()
                        .parse()
                        .unwrap_or(u64::MAX);
                    let computed = if blob_size > MAX_BLOB_SCAN_BYTES {
                        let mut set = BTreeSet::new();
                        set.insert("oversized-blob");
                        (set, false)
                    } else {
                        let raw = run_git(repo, &["cat-file", "blob", oid])?;
                        let verified_magic = has_verified_media_magic(&raw);
                        let text = decode_blob_text(&raw);
                        (inspect_text_rules(&text, &policy), verified_magic)
                    };
                    blob_cache.insert(oid.clone(), computed.clone());
                    computed
                };
                let is_verified_media =
                    verified_media_magic && is_binary_media_asset_path(&path);
                if blob_hits.contains("email")
                    && (is_verified_media
                        || policy.email_exempt_paths.iter().any(|ex| {
                            !ex.is_empty()
                                && path
                                    .to_ascii_lowercase()
                                    .contains(&ex.to_ascii_lowercase())
                        }))
                {
                    blob_hits.remove("email");
                }
                if !blob_hits.is_empty() {
                    finding_set.insert(RedactedFinding {
                        commit: short.clone(),
                        location: "blob".into(),
                        categories: blob_hits.into_iter().collect::<Vec<_>>().join(","),
                    });
                }
            }
        }
    }

    Ok(ScanReport {
        checked_commits: checked.len(),
        findings: finding_set.into_iter().collect(),
    })
}

/// Scan a commit range (e.g. `HEAD` or `base..HEAD`) and return a redacted report.
pub fn scan_range(repo: &Path, range: &str) -> Result<ScanReport, String> {
    let resolved = resolve_range(repo, range)?;
    scan_resolved_ranges(repo, &[resolved])
}

fn resolve_new_branch_fallback(repo: &Path, local: &str) -> String {
    for base_ref in [
        "origin/main",
        "origin/master",
        "origin/HEAD",
        "main",
        "master",
    ] {
        let Ok(out) = run_git(repo, &["rev-parse", "--verify", &format!("{base_ref}^{{commit}}")])
        else {
            continue;
        };
        let base_oid = String::from_utf8_lossy(&out).trim().to_owned();
        if !is_valid_oid(&base_oid) || base_oid.eq_ignore_ascii_case(local) {
            continue;
        }
        let range = format!("{base_oid}..{local}");
        if let Ok(cnt_out) = run_git(repo, &["rev-list", "--count", &range]) {
            let count: usize = String::from_utf8_lossy(&cnt_out)
                .trim()
                .parse()
                .unwrap_or(0);
            if count > 0 {
                return range;
            }
        }
        return local.to_owned();
    }
    local.to_owned()
}

fn object_exists_locally(repo: &Path, oid: &str) -> bool {
    run_git(repo, &["cat-file", "-e", &format!("{oid}^{{commit}}")]).is_ok()
}

/// Parse Git `pre-push` stdin ref updates and scan all outgoing commits fail-closed.
pub fn run_pre_push_hook(repo: &Path, stdin_text: &str) -> Result<ScanReport, String> {
    let mut ranges = Vec::new();
    for line in stdin_text.lines().filter(|l| !l.trim().is_empty()) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() != 4 {
            return Err("Invalid pre-push ref update line.".into());
        }
        let local = fields[1];
        let remote = fields[3];
        if !is_valid_oid(local) || !is_valid_oid(remote) {
            return Err("Invalid pre-push object ID.".into());
        }
        if local.bytes().all(|b| b == b'0') {
            continue;
        }
        if remote.bytes().all(|b| b == b'0') || !object_exists_locally(repo, remote) {
            ranges.push(resolve_new_branch_fallback(repo, local));
        } else {
            ranges.push(format!("{remote}..{local}"));
        }
    }
    scan_resolved_ranges(repo, &ranges)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    fn temp_repo() -> PathBuf {
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("aegis-gitguard-test-{}-{id}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        assert!(Command::new("git")
            .args(["init", "-q"])
            .current_dir(&dir)
            .status()
            .unwrap()
            .success());
        assert!(Command::new("git")
            .args(["config", "user.name", "AegisTest"])
            .current_dir(&dir)
            .status()
            .unwrap()
            .success());
        let test_email = format!("noreply{}users.noreply.github.com", "@");
        assert!(Command::new("git")
            .args(["config", "user.email", &test_email])
            .current_dir(&dir)
            .status()
            .unwrap()
            .success());
        dir
    }

    #[test]
    fn detects_secrets_env_models_and_gemini_media_without_leaking_values() {
        let policy = SanitizePolicy::default();
        let fake_gh = format!("{}{}", "ghp_", "A1b2C3d4E5f6G7h8I9j0K1l2");
        assert!(inspect_text_rules(&fake_gh, &policy).contains("secret"));

        let fake_path = format!("{}:\\{}\\alice\\project", 'Z', "Users");
        assert!(inspect_text_rules(&fake_path, &policy).contains("local-path"));

        let fake_email = format!("{}{}{}", "alice", "@", "personal-domain.test");
        assert!(inspect_text_rules(&fake_email, &policy).contains("email"));
        let noreply = format!("{}{}{}", "123+dev", "@", "users.noreply.github.com");
        assert!(!inspect_text_rules(&noreply, &policy).contains("email"));

        assert!(inspect_path_rules("config/.env.local", &policy).contains("env-file"));
        assert!(!inspect_path_rules(".env.example", &policy).contains("env-file"));
        assert!(inspect_path_rules("models/skin.tflite", &policy).contains("model-binary"));

        // Gemini media API misuse blocked while TTS audio-only allowed
        let bad_media = format!(
            "url = 'https://{}.{}/v1beta/models/{}4.0:predict'",
            "generativelanguage", "googleapis.com", concat!("ima", "gen-")
        );
        assert!(inspect_text_rules(&bad_media, &policy).contains("gemini-media-api"));

        let ok_tts = format!(
            "url = 'https://{}.{}/v1beta/models/gemini-3.8-flash-tts' # AUDIO",
            "generativelanguage", "googleapis.com"
        );
        assert!(!inspect_text_rules(&ok_tts, &policy).contains("gemini-media-api"));
    }

    #[test]
    fn arm_preserves_existing_custom_hook_and_scans_commits_redacted() {
        let repo = temp_repo();
        let hook = repo.join(".git").join("hooks").join("pre-push");
        fs::write(&hook, "#!/bin/sh\necho custom-hook\n").unwrap();
        assert_eq!(inspect_repo(&repo).state, HookState::UnmanagedHook);

        let armed = arm_repo(&repo, Path::new("aegis-dock.exe"), false).unwrap();
        assert_eq!(armed.state, HookState::ArmedAegis);
        assert!(armed.preserved_original);
        assert!(repo
            .join(".git")
            .join("hooks")
            .join("pre-push.sanitizer-original")
            .is_file());

        // Commit a clean file first
        fs::write(repo.join("README.md"), "# Demo\n").unwrap();
        assert!(Command::new("git")
            .args(["add", "README.md"])
            .current_dir(&repo)
            .status()
            .unwrap()
            .success());
        assert!(Command::new("git")
            .args(["commit", "-q", "-m", "clean init"])
            .current_dir(&repo)
            .status()
            .unwrap()
            .success());
        let clean = scan_range(&repo, "HEAD").unwrap();
        assert!(clean.is_clean());

        // Commit a synthetic secret and verify redacted output never includes secret text
        let secret_val = format!("{}{}", "ghp_", "Zz99Yy88Xx77Ww66Vv55Uu44");
        fs::write(repo.join("leak.txt"), format!("token = {secret_val}\n")).unwrap();
        assert!(Command::new("git")
            .args(["add", "leak.txt"])
            .current_dir(&repo)
            .status()
            .unwrap()
            .success());
        assert!(Command::new("git")
            .args(["commit", "-q", "-m", "test secret"])
            .current_dir(&repo)
            .status()
            .unwrap()
            .success());
        let blocked = scan_range(&repo, "HEAD").unwrap();
        assert!(!blocked.is_clean());
        let serialized = serde_json::to_string(&blocked).unwrap();
        assert!(!serialized.contains(&secret_val));
        assert!(!serialized.contains("leak.txt"));
        assert!(serialized.contains("secret"));

        // Disarm restores original custom hook
        let disarmed = disarm_repo(&repo, false).unwrap();
        assert_eq!(disarmed.state, HookState::UnmanagedHook);
        assert!(fs::read_to_string(&hook).unwrap().contains("custom-hook"));

        let _ = fs::remove_dir_all(repo);
    }

    #[test]
    fn detects_utf16_unquoted_and_js_gemini_media_bypasses() {
        let policy = SanitizePolicy::default();
        let secret_src = concat!("api_key=", "AbCdEfGh1234567890Xy");
        let mut utf16 = vec![0xFFu8, 0xFEu8];
        for u in secret_src.encode_utf16() {
            utf16.extend_from_slice(&u.to_le_bytes());
        }
        let decoded = decode_blob_text(&utf16);
        assert!(inspect_text_rules(&decoded, &policy).contains("secret"));

        let gkey = concat!("AI", "zaSyAbCdEfGhIjKlMnOpQrStUvWx1234");
        assert!(inspect_text_rules(gkey, &policy).contains("secret"));
        let sk_live = concat!("sk_", "live_", "AbCdEfGh1234567890");
        assert!(inspect_text_rules(sk_live, &policy).contains("secret"));

        let js_media = concat!(
            "import { GoogleGenAI } from '@google/",
            "genai'; ai.models.generate_",
            "images({ model: 'ima",
            "gen-3.0' });"
        );
        assert!(inspect_text_rules(js_media, &policy).contains("gemini-media-api"));
    }

    fn git_commit(repo: &Path, filename: &str, content: &str, msg: &str) -> String {
        fs::write(repo.join(filename), content).unwrap();
        assert!(Command::new("git")
            .args(["add", filename])
            .current_dir(repo)
            .status()
            .unwrap()
            .success());
        assert!(Command::new("git")
            .args(["commit", "-q", "-m", msg])
            .current_dir(repo)
            .status()
            .unwrap()
            .success());
        let out = run_git(repo, &["rev-parse", "HEAD"]).unwrap();
        String::from_utf8_lossy(&out).trim().to_owned()
    }

    #[test]
    fn policy_defaults_enable_billing_media_and_model_weight_shields() {
        let policy = SanitizePolicy::default();
        assert!(policy.block_billing_media_api);
        assert!(policy.block_model_weights);

        let parsed: SanitizePolicy = serde_json::from_str("{}").unwrap();
        assert!(parsed.block_billing_media_api);
        assert!(parsed.block_model_weights);
    }

    #[test]
    fn blocks_all_seven_model_weight_extensions_when_enabled() {
        let policy = SanitizePolicy::default();
        for ext in ["gguf", "safetensors", "onnx", "pt", "pth", "tflite", "task"] {
            let path = format!("weights/model.{ext}");
            assert!(
                inspect_path_rules(&path, &policy).contains("model-binary"),
                "{path} must be blocked"
            );
        }
    }

    #[test]
    fn respects_block_model_weights_false_override() {
        let policy = SanitizePolicy {
            block_model_weights: false,
            ..SanitizePolicy::default()
        };
        assert!(!inspect_path_rules("weights/model.gguf", &policy).contains("model-binary"));
        assert!(!inspect_path_rules("weights/model.pth", &policy).contains("model-binary"));
    }

    #[test]
    fn respects_block_billing_media_api_false_override() {
        let policy = SanitizePolicy {
            block_billing_media_api: false,
            ..SanitizePolicy::default()
        };
        let media = format!(
            "https://{}.{}/v1beta/models/{}4.0:predict",
            "generativelanguage",
            "googleapis.com",
            concat!("ima", "gen-")
        );
        assert!(!inspect_text_rules(&media, &policy).contains("gemini-media-api"));
    }

    #[test]
    fn pre_push_hook_new_branch_all_zeros_falls_back_to_main_base() {
        let repo = temp_repo();
        let _ = Command::new("git")
            .args(["checkout", "-q", "-b", "main"])
            .current_dir(&repo)
            .status();
        let _base_sha = git_commit(&repo, "base.txt", "clean base\n", "init main");

        assert!(Command::new("git")
            .args(["checkout", "-q", "-b", "feat-new"])
            .current_dir(&repo)
            .status()
            .unwrap()
            .success());
        let tip_sha = git_commit(&repo, "feat.txt", "clean feature\n", "add feature");
        let zeros = "0".repeat(40);
        let stdin = format!("refs/heads/feat-new {tip_sha} refs/heads/feat-new {zeros}\n");

        let report = run_pre_push_hook(&repo, &stdin).unwrap();
        assert!(report.is_clean());
        assert_eq!(report.checked_commits, 1);
        let _ = fs::remove_dir_all(repo);
    }

    #[test]
    fn pre_push_hook_missing_remote_oid_falls_back_cleanly_without_error() {
        let repo = temp_repo();
        let _ = Command::new("git")
            .args(["checkout", "-q", "-b", "main"])
            .current_dir(&repo)
            .status();
        let _base_sha = git_commit(&repo, "base.txt", "clean\n", "base");
        assert!(Command::new("git")
            .args(["checkout", "-q", "-b", "topic"])
            .current_dir(&repo)
            .status()
            .unwrap()
            .success());
        let tip_sha = git_commit(&repo, "topic.txt", "ok\n", "topic");
        let missing_remote = "a".repeat(40);
        let stdin = format!("refs/heads/topic {tip_sha} refs/heads/topic {missing_remote}\n");

        let report = run_pre_push_hook(&repo, &stdin).unwrap();
        assert!(report.is_clean());
        assert_eq!(report.checked_commits, 1);
        let _ = fs::remove_dir_all(repo);
    }

    #[test]
    fn pre_push_hook_new_branch_with_no_default_ref_scans_all_reachable_commits() {
        let repo = temp_repo();
        let _ = Command::new("git")
            .args(["checkout", "-q", "-b", "orphan-only"])
            .current_dir(&repo)
            .status();
        let _c1 = git_commit(&repo, "a.txt", "ok\n", "c1");
        let c2 = git_commit(&repo, "b.txt", "ok2\n", "c2");
        let zeros = "0".repeat(40);
        let stdin = format!("refs/heads/orphan-only {c2} refs/heads/orphan-only {zeros}\n");

        let report = run_pre_push_hook(&repo, &stdin).unwrap();
        assert!(report.is_clean());
        assert_eq!(report.checked_commits, 2);
        let _ = fs::remove_dir_all(repo);
    }

    #[test]
    fn pre_push_hook_new_branch_equal_to_main_still_scans_commit_without_panic() {
        let repo = temp_repo();
        let _ = Command::new("git")
            .args(["checkout", "-q", "-b", "main"])
            .current_dir(&repo)
            .status();
        let tip = git_commit(&repo, "a.txt", "clean\n", "init");
        let zeros = "0".repeat(40);
        let stdin = format!("refs/heads/main {tip} refs/heads/main {zeros}\n");

        let report = run_pre_push_hook(&repo, &stdin).unwrap();
        assert!(report.is_clean());
        assert_eq!(report.checked_commits, 1);
        let _ = fs::remove_dir_all(repo);
    }

    #[test]
    fn pre_push_hook_ignores_branch_deletion_lines() {
        let repo = temp_repo();
        let tip = git_commit(&repo, "a.txt", "clean\n", "init");
        let zeros = "0".repeat(40);
        let stdin = format!("(delete) {zeros} refs/heads/old {tip}\n");

        let report = run_pre_push_hook(&repo, &stdin).unwrap();
        assert!(report.is_clean());
        assert_eq!(report.checked_commits, 0);
        let _ = fs::remove_dir_all(repo);
    }

    #[test]
    fn record_and_read_last_block_event_roundtrip_redacted() {
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("aegis-lastblock-test-{}-{id}", std::process::id()));
        let path = dir.join("last-block.json");
        assert!(read_last_block(&path).is_none());

        let event = LastBlockEvent {
            timestamp_secs: 1_781_524_800,
            repo_name: "demo-repo".into(),
            finding_count: 2,
            categories: vec!["gemini-media-api".into(), "secret".into()],
        };
        record_last_block(&path, &event).unwrap();
        let loaded = read_last_block(&path).unwrap();
        assert_eq!(loaded, event);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn default_last_block_path_ends_with_aegisdock_last_block_json() {
        let p = default_last_block_path();
        assert_eq!(
            p.file_name().and_then(|n| n.to_str()),
            Some("last-block.json")
        );
        assert_eq!(
            p.parent().and_then(|d| d.file_name()).and_then(|n| n.to_str()),
            Some("AegisDock")
        );
    }

    // --- Round 2 (B-6): Deterministic PRNG Fuzzing, ReDoS, Bypass & OID Hardening Tests ---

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
    }

    #[test]
    fn fuzz_1024_seeds_korean_paths_binary_headers_utf8_boundaries_and_100kb_minified_js() {
        let policy = SanitizePolicy::default();
        let mut rng = SplitMix64::new(0xAE61_5B06_0003);
        let started = std::time::Instant::now();

        let paths = [
            "한글 폴더/공백 파일 이름.rs",
            "docs/이모지_🚀_가이드.md",
            "nested\\win\\경로\\test.txt",
            "a/b/c/😀😁😂🤣.json",
        ];

        // 100KB minified single-line JS bundle with adversarial unclosed quotes & repeated keys
        let mut bundle_100kb = String::with_capacity(102 * 1024);
        while bundle_100kb.len() < 100 * 1024 {
            bundle_100kb.push_str("var api_key=\"unclosed;function f(a,b){return a+b;}//한글🚀;");
        }
        let hits = inspect_text_rules(&bundle_100kb, &policy);
        assert!(!hits.contains("secret"));

        for seed in 0..1024usize {
            match seed % 5 {
                0 => {
                    let p = paths[seed % paths.len()];
                    let _ = inspect_path_rules(p, &policy);
                }
                1 => {
                    // Binary headers (PNG/ELF/ZIP/UTF-16/random bytes) through decode_blob_text
                    let mut raw = match seed % 3 {
                        0 => b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR".to_vec(),
                        1 => b"\xFF\xFE\x41\x00\x42\x00\xFF".to_vec(), // odd-length UTF-16LE
                        _ => b"\xFE\xFF\x00\x41\x00".to_vec(),          // odd-length UTF-16BE
                    };
                    for _ in 0..64 {
                        raw.push((rng.next_u64() & 0xFF) as u8);
                    }
                    let decoded = decode_blob_text(&raw);
                    let _ = inspect_text_rules(&decoded, &policy);
                }
                2 => {
                    // Multibyte UTF-8 near slicing/prefix boundaries
                    let utf8_str = format!("한글테스트🚀✨{}@{}.invalid", seed, "예시");
                    let _ = safe_prefix_chars(&utf8_str, 12);
                    let _ = safe_prefix_bytes(&utf8_str, 12);
                    let _ = inspect_text_rules(&utf8_str, &policy);
                }
                3 => {
                    // Adversarial repeated '@' and backslash runs
                    let mut s = String::with_capacity(256);
                    for _ in 0..64 {
                        s.push_str(if seed % 2 == 0 { "a@b." } else { "\\\\\\\\" });
                    }
                    let _ = inspect_text_rules(&s, &policy);
                }
                _ => {
                    // Random ASCII + UTF-8 fuzz chunk
                    let len = 32 + (rng.next_u64() as usize % 256);
                    let mut raw = Vec::with_capacity(len);
                    for _ in 0..len {
                        raw.push((rng.next_u64() & 0xFF) as u8);
                    }
                    let text = String::from_utf8_lossy(&raw);
                    let _ = inspect_text_rules(&text, &policy);
                }
            }
        }

        // Linear-time verification: 1,024 fuzz cases + 100KB bundle must finish well within 5s
        assert!(
            started.elapsed().as_secs() < 5,
            "fuzz + 100KB bundle took too long: {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn blocks_model_weight_case_variants_and_gemini_media_bypass_variants() {
        let policy = SanitizePolicy::default();
        for variant in [
            "weights/Model.GGUF",
            "weights/Model.SafeTensors",
            "weights/Model.ONNX",
            "weights/Model.PT",
            "weights/Model.PTH",
            "weights/Model.TFLite",
            "weights/Model.TASK",
            "nested\\sub\\model.GGUF",
        ] {
            assert!(
                inspect_path_rules(variant, &policy).contains("model-binary"),
                "{variant} must be blocked"
            );
        }

        // Bypass variants for paid Gemini image/video API (assembled via concat!/format! for lint safety)
        let bypass_cases = [
            // Mixed case + escaped slashes + camelCase method
            format!(
                "https:\\/\\/{}.{}\\/v1beta\\/models:{}()",
                "GenerativeLanguage",
                "GoogleApis.com",
                concat!("generate", "Images")
            ),
            // URL-encoded slash + env API key + video model
            format!(
                "export {}=x && curl https://example.test%2F{}2.0",
                concat!("GEMINI_", "API_KEY"),
                concat!("ve", "o-")
            ),
            // Extra whitespace in Python SDK import + image modality enum
            format!(
                "from   google   import   {} ; cfg = {}",
                "genai",
                concat!("Modality.", "IMAGE")
            ),
            // Alternate env API key + image MIME type
            format!(
                "{} + mimeType='{}'",
                concat!("GOOGLE_", "API_KEY"),
                concat!("image/", "png")
            ),
        ];
        for (i, payload) in bypass_cases.iter().enumerate() {
            assert!(
                inspect_text_rules(payload, &policy).contains("gemini-media-api"),
                "bypass case {i} must be blocked"
            );
        }
    }

    #[test]
    fn pre_push_hook_rejects_malformed_empty_and_non_ascii_oids_safely() {
        let repo = temp_repo();
        let _tip = git_commit(&repo, "clean.txt", "ok\n", "init");

        let bad_inputs = [
            "refs/heads/main 1234 refs/heads/main 0000000000000000000000000000000000000000\n",
            "refs/heads/main 한글오아이디가들어간경우0000000000000000000000 refs/heads/main 0000000000000000000000000000000000000000\n",
            "refs/heads/main 0000000000000000000000000000000000000000 refs/heads/main\n",
            "refs/heads/main zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz refs/heads/main 0000000000000000000000000000000000000000\n",
        ];
        for stdin in bad_inputs {
            assert!(
                run_pre_push_hook(&repo, stdin).is_err(),
                "malformed pre-push stdin must fail-closed: {stdin}"
            );
        }

        // Empty stdin is clean (0 commits)
        let empty = run_pre_push_hook(&repo, "   \n\n").unwrap();
        assert!(empty.is_clean());
        assert_eq!(empty.checked_commits, 0);

        // All-zero 64-char SHA-256 deletion line is safely ignored
        let z64 = "0".repeat(64);
        let del64 = format!("(delete) {z64} refs/heads/old {z64}\n");
        let rep = run_pre_push_hook(&repo, &del64).unwrap();
        assert!(rep.is_clean());
        assert_eq!(rep.checked_commits, 0);

        let _ = fs::remove_dir_all(repo);
    }

    #[test]
    fn binary_media_magic_relaxes_only_email_and_never_bypasses_fake_extensions_or_nul_secrets() {
        let repo = temp_repo();
        let fake_pem = format!(
            "{}RSA {}{}\nMIIEpAIBAAKCAQEA0Z3VS5JJcds3xfn/ygWyF8PbnGy0AHB7M\n{}RSA {}{}\n",
            concat!("-----BE", "GIN "),
            concat!("PRIVATE ", "KEY"),
            "-----",
            concat!("-----E", "ND "),
            concat!("PRIVATE ", "KEY"),
            "-----"
        );
        let personal_email = format!("alice{}personal-domain.ba", "@");

        // 1. Verified binary .gif, .mp4, .png, .webp, .jpg with random email-like bytes (no secrets) -> PASS
        let mut gif_bytes = b"GIF89a\x00\x01\x00\x01\x80\x00\x00".to_vec();
        gif_bytes.extend_from_slice(format!("{personal_email}\x00\x3b").as_bytes());
        fs::write(repo.join("hero.gif"), &gif_bytes).unwrap();

        let mut mp4_bytes = b"\x00\x00\x00\x18ftypmp42\x00\x00\x00\x00mp42isom".to_vec();
        mp4_bytes.extend_from_slice(format!("dev{}corp-internal.ba\x00", "@").as_bytes());
        mp4_bytes.push(0xFF);
        fs::write(repo.join("launch.mp4"), &mp4_bytes).unwrap();

        let mut png_bytes = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR".to_vec();
        png_bytes.extend_from_slice(format!("{personal_email}\x00").as_bytes());
        fs::write(repo.join("real.png"), &png_bytes).unwrap();

        let mut webp_bytes = b"RIFF\x24\x00\x00\x00WEBP".to_vec();
        webp_bytes.extend_from_slice(format!("{personal_email}\x00").as_bytes());
        fs::write(repo.join("real.webp"), &webp_bytes).unwrap();

        let mut jpg_bytes = vec![0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10];
        jpg_bytes.extend_from_slice(format!("{personal_email}\x00").as_bytes());
        fs::write(repo.join("real.jpg"), &jpg_bytes).unwrap();

        assert!(Command::new("git")
            .args(["add", "hero.gif", "launch.mp4", "real.png", "real.webp", "real.jpg"])
            .current_dir(&repo)
            .status()
            .unwrap()
            .success());
        assert!(Command::new("git")
            .args(["commit", "-q", "-m", "add verified binary media assets"])
            .current_dir(&repo)
            .status()
            .unwrap()
            .success());
        let media_report = scan_range(&repo, "HEAD").unwrap();
        assert!(
            media_report.is_clean(),
            "verified binary media must relax compressed-stream email noise: {media_report:?}"
        );

        // 2. Regression (a): text file disguised with .png extension (no PNG magic) -> MUST BLOCK email + secret
        let _ = git_commit(
            &repo,
            "a_text_named.png",
            &format!("{fake_pem}\ncontact={personal_email}\n"),
            "add disguised png",
        );
        let fake_png_rep = scan_range(&repo, "HEAD~1..HEAD").unwrap();
        assert!(
            fake_png_rep
                .findings
                .iter()
                .any(|f| f.location == "blob" && f.categories.contains("secret") && f.categories.contains("email")),
            "disguised .png text file must block both secret and email: {fake_png_rep:?}"
        );

        // 3. Regression (b): .txt starting with a leading NUL byte -> MUST BLOCK email + secret
        let mut nul_txt = vec![0x00u8];
        nul_txt.extend_from_slice(format!("{fake_pem}\ncontact={personal_email}\n").as_bytes());
        fs::write(repo.join("nul_prefixed.txt"), &nul_txt).unwrap();
        assert!(Command::new("git")
            .args(["add", "nul_prefixed.txt"])
            .current_dir(&repo)
            .status()
            .unwrap()
            .success());
        assert!(Command::new("git")
            .args(["commit", "-q", "-m", "add nul-prefixed secret txt"])
            .current_dir(&repo)
            .status()
            .unwrap()
            .success());
        let nul_txt_rep = scan_range(&repo, "HEAD~1..HEAD").unwrap();
        assert!(
            nul_txt_rep
                .findings
                .iter()
                .any(|f| f.location == "blob" && f.categories.contains("secret") && f.categories.contains("email")),
            "NUL-prefixed .txt must block both secret and email: {nul_txt_rep:?}"
        );

        // 4. Regression (c): SQLite-style header with NULs + secret/email -> MUST BLOCK email + secret
        let mut sqlite_blob = b"SQLite format 3\x00\x10\x00\x01\x01\x00\x40\x20\x20\x00\x00\x00\x01".to_vec();
        sqlite_blob.extend_from_slice(format!("{fake_pem}\x00\x00{personal_email}\x00").as_bytes());
        fs::write(repo.join("cache_dump.dat"), &sqlite_blob).unwrap();
        assert!(Command::new("git")
            .args(["add", "cache_dump.dat"])
            .current_dir(&repo)
            .status()
            .unwrap()
            .success());
        assert!(Command::new("git")
            .args(["commit", "-q", "-m", "add sqlite-style blob with secret"])
            .current_dir(&repo)
            .status()
            .unwrap()
            .success());
        let sqlite_rep = scan_range(&repo, "HEAD~1..HEAD").unwrap();
        assert!(
            sqlite_rep
                .findings
                .iter()
                .any(|f| f.location == "blob" && f.categories.contains("secret") && f.categories.contains("email")),
            "SQLite-style NUL blob must block both secret and email: {sqlite_rep:?}"
        );

        // 5. Polyglot verified PNG (PEM key) & verified WEBP (vendor API token) -> MUST STILL BLOCK secret
        let mut polyglot_png = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00".to_vec();
        polyglot_png.extend_from_slice(fake_pem.as_bytes());
        fs::write(repo.join("polyglot_secret.png"), &polyglot_png).unwrap();
        assert!(Command::new("git")
            .args(["add", "polyglot_secret.png"])
            .current_dir(&repo)
            .status()
            .unwrap()
            .success());
        assert!(Command::new("git")
            .args(["commit", "-q", "-m", "add polyglot png with secret"])
            .current_dir(&repo)
            .status()
            .unwrap()
            .success());
        let polyglot_rep = scan_range(&repo, "HEAD~1..HEAD").unwrap();
        assert!(
            polyglot_rep
                .findings
                .iter()
                .any(|f| f.location == "blob" && f.categories.contains("secret")),
            "polyglot PNG with hidden secret must still block secret: {polyglot_rep:?}"
        );

        let vendor_token = format!("{}{}", concat!("sk-", "proj-"), "Aa11Bb22Cc33Dd44Ee55Ff66");
        let mut polyglot_webp = b"RIFF\x40\x00\x00\x00WEBP\x00\x00".to_vec();
        polyglot_webp.extend_from_slice(format!("EXIF={vendor_token}\x00").as_bytes());
        fs::write(repo.join("polyglot_token.webp"), &polyglot_webp).unwrap();
        assert!(Command::new("git")
            .args(["add", "polyglot_token.webp"])
            .current_dir(&repo)
            .status()
            .unwrap()
            .success());
        assert!(Command::new("git")
            .args(["commit", "-q", "-m", "add polyglot webp with vendor token"])
            .current_dir(&repo)
            .status()
            .unwrap()
            .success());
        let webp_tok_rep = scan_range(&repo, "HEAD~1..HEAD").unwrap();
        assert!(
            webp_tok_rep
                .findings
                .iter()
                .any(|f| f.location == "blob" && f.categories.contains("secret")),
            "polyglot WEBP with vendor API token must still block secret: {webp_tok_rep:?}"
        );

        // 6. Normal .txt control with secret -> MUST BLOCK
        let secret_val = format!("{}{}", concat!("gh", "p_"), "Aa11Bb22Cc33Dd44Ee55Ff66");
        let _ = git_commit(&repo, "notes.txt", &format!("token={secret_val}\n"), "add txt secret");
        let txt_report = scan_range(&repo, "HEAD~1..HEAD").unwrap();
        assert!(!txt_report.is_clean());
        assert!(txt_report.findings.iter().any(|f| f.categories.contains("secret")));

        // 7. UTF-16LE BOM and heuristic (no-BOM) secret blobs -> MUST BLOCK
        let utf16_secret = concat!("api_key=", "ZzYyXxWw1234567890Ab");
        let mut utf16_bom = vec![0xFFu8, 0xFEu8];
        for u in utf16_secret.encode_utf16() {
            utf16_bom.extend_from_slice(&u.to_le_bytes());
        }
        fs::write(repo.join("utf16_bom.txt"), &utf16_bom).unwrap();

        let mut utf16_nobom = Vec::new();
        for u in utf16_secret.encode_utf16() {
            utf16_nobom.extend_from_slice(&u.to_le_bytes());
        }
        fs::write(repo.join("utf16_nobom.txt"), &utf16_nobom).unwrap();

        assert!(Command::new("git")
            .args(["add", "utf16_bom.txt", "utf16_nobom.txt"])
            .current_dir(&repo)
            .status()
            .unwrap()
            .success());
        assert!(Command::new("git")
            .args(["commit", "-q", "-m", "add utf16 secrets"])
            .current_dir(&repo)
            .status()
            .unwrap()
            .success());
        let utf16_report = scan_range(&repo, "HEAD~1..HEAD").unwrap();
        assert!(!utf16_report.is_clean());
        assert!(utf16_report
            .findings
            .iter()
            .any(|f| f.location == "blob" && f.categories.contains("secret")));

        let _ = fs::remove_dir_all(repo);
    }
}
