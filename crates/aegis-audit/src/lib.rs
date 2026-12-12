//! Read-only permission auditor for 10 AI coding agents (Claude Code, Codex, Cursor,
//! Antigravity, OpenCode, Devin, Windsurf, Cline, Roo Code, Aider / Continue).
//!
//! Security invariant: this crate NEVER opens or reads credential/secret files
//! (`auth.json`, `.credentials.json`, `oauth_creds.json`, `credentials.json`, `*.pem`,
//! `*.key`, `*.p12`, `*.pfx`, `.env*`, browser cookies/keyring).
//! Detected plaintext secrets are always emitted as `[REDACTED]`.
//! Optional hardening actions require an explicit dry-run preview and create a
//! timestamped backup before atomic replacement.

#![warn(missing_docs)]

use serde::ser::SerializeStruct;
use serde::{Deserialize, Serialize, Serializer};
use serde_json::Value;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

const MAX_AUDIT_FILE_BYTES: u64 = 4 * 1024 * 1024;
const MAX_DEVIN_JSON_DEPTH: usize = 64;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Diagnostic severity level ordered from highest risk to healthy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    /// Executes or deletes without prompt and without a blocking guard.
    High = 0,
    /// Broad workspace trust, unpinned execution, or missing deny rules.
    Medium = 1,
    /// Informational cleanup or audit activity notice.
    Info = 2,
    /// Healthy posture with expected guardrails active.
    Ok = 3,
}

/// Optional remediation action that can be previewed and applied with backup.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum HardeningAction {
    /// Set `allowNonWorkspaceAccess` to `false` in Antigravity CLI settings.
    DisableAgyNonWorkspaceAccess {
        /// Settings file path to update.
        target_path: PathBuf,
    },
    /// Remove an overly broad path from `trustedWorkspaces`.
    RemoveBroadTrustedWorkspace {
        /// Settings file path to update.
        target_path: PathBuf,
        /// Exact workspace path entry to remove.
        workspace_entry: String,
    },
    /// Add baseline destructive-command deny rules to Claude Code `settings.json`.
    AddClaudeBaselineDeny {
        /// Settings file path to update.
        target_path: PathBuf,
    },
}

/// One audited configuration item.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    /// Agent display name (`Claude Code`, `Codex`, `Cursor`, `agy`).
    pub agent: String,
    /// Compact home-relative display path (`~/...`).
    pub where_path: String,
    /// Audited setting label.
    pub item: String,
    /// Observed setting value (never contains raw credentials).
    pub value: String,
    /// Assessed risk severity.
    pub level: Severity,
    /// Concrete remediation guidance.
    pub advice: String,
    /// Optional safe opt-in hardening action.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub action: Option<HardeningAction>,
}

/// Per-agent summary for compact HUD display and dashboard filtering.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct AgentSummary {
    /// Agent display name.
    pub agent: String,
    /// Short HUD identifier (`Claude`, `Codex`, `Cursor`, `agy`, `OpenCode`, `Devin`, ...).
    pub short_name: String,
    /// Whether any configuration file for this agent was found.
    pub detected: bool,
    /// Highest severity observed for this agent.
    pub status: Severity,
    /// Count of `High` findings.
    pub high: usize,
    /// Count of `Medium` findings.
    pub medium: usize,
    /// Count of `Info` findings.
    pub info: usize,
}

impl AgentSummary {
    /// Stable slug identifier for UI filters and badges.
    pub fn id(&self) -> &'static str {
        agent_slug(&self.agent)
    }

    /// Alias for [`Self::detected`] indicating whether the agent was detected locally.
    pub fn installed(&self) -> bool {
        self.detected
    }
}

impl Serialize for AgentSummary {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut st = serializer.serialize_struct("AgentSummary", 9)?;
        st.serialize_field("id", self.id())?;
        st.serialize_field("agent", &self.agent)?;
        st.serialize_field("short_name", &self.short_name)?;
        st.serialize_field("detected", &self.detected)?;
        st.serialize_field("installed", &self.detected)?;
        st.serialize_field("status", &self.status)?;
        st.serialize_field("high", &self.high)?;
        st.serialize_field("medium", &self.medium)?;
        st.serialize_field("info", &self.info)?;
        st.end()
    }
}

/// Map an agent display name to its stable slug identifier.
pub fn agent_slug(agent: &str) -> &'static str {
    match agent {
        "Claude Code" => "claude-code",
        "Codex" => "codex",
        "Cursor" => "cursor",
        "agy" | "Antigravity (agy)" => "antigravity",
        "OpenCode" => "opencode",
        "Devin" => "devin",
        "Windsurf" => "windsurf",
        "Cline" => "cline",
        "Roo Code" => "roo-code",
        "Aider / Continue" => "aider-continue",
        _ => "unknown",
    }
}

/// Complete read-only audit snapshot across all 10 supported AI coding agents.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditReport {
    /// Sorted findings (most severe first).
    pub findings: Vec<Finding>,
    /// Fixed 10-agent summary table for HUD and dashboard cards.
    pub agents: Vec<AgentSummary>,
    /// Total `High` findings.
    pub high_count: usize,
    /// Total `Medium` findings.
    pub medium_count: usize,
    /// Total `Info` findings.
    pub info_count: usize,
    /// Total `Ok` findings.
    pub ok_count: usize,
    /// Number of guard blocks recorded in the last 7 days (`agy-guard.log`).
    pub recent_guard_blocks_7d: usize,
}

/// Dry-run preview of a safe opt-in hardening action.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HardeningPreview {
    /// Target settings file that will be updated.
    pub target_path: PathBuf,
    /// Human-readable summary of the exact modification.
    pub summary: String,
    /// Whether the action would actually modify the file.
    pub would_change: bool,
}

/// Result of applying a hardening action after creating a backup.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HardeningResult {
    /// Target settings file that was updated.
    pub target_path: PathBuf,
    /// Backup copy created before writing.
    pub backup_path: PathBuf,
    /// Human-readable confirmation summary.
    pub summary: String,
}

/// Return `true` if `path` points to a credential or secret file that MUST NEVER be read.
pub fn is_forbidden_credential_path(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    let lower = name.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "auth.json"
            | ".credentials.json"
            | "oauth_creds.json"
            | "credentials.json"
            | "id_rsa"
            | "id_ed25519"
            | "id_ecdsa"
            | "id_dsa"
            | ".env"
            | "cookies"
            | "cookies.sqlite"
            | "login data"
            | "web data"
            | "key4.db"
            | "logins.json"
            | "local state"
    ) || lower.contains("keyring")
    {
        return true;
    }
    if lower.starts_with(".env.")
        && !matches!(
            lower.as_str(),
            ".env.example" | ".env.sample" | ".env.template"
        )
    {
        return true;
    }
    matches!(
        Path::new(&lower).extension().and_then(|e| e.to_str()),
        Some("pem" | "key" | "p12" | "pfx")
    )
}

fn is_reparse_or_symlink(path: &Path) -> bool {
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
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return true;
        }
    }
    false
}

fn has_reparse_in_chain(path: &Path) -> bool {
    let mut current = Some(path);
    let mut depth = 0usize;
    while let Some(cur) = current {
        if cur.parent().is_none() {
            break;
        }
        if is_reparse_or_symlink(cur) {
            return true;
        }
        depth += 1;
        if depth >= 6 {
            break;
        }
        current = cur.parent();
    }
    false
}

fn read_text_safely(path: &Path) -> Option<String> {
    if is_forbidden_credential_path(path) || has_reparse_in_chain(path) || !path.is_file() {
        return None;
    }
    let meta = fs::metadata(path).ok()?;
    if meta.len() > MAX_AUDIT_FILE_BYTES {
        return None;
    }
    let file = fs::File::open(path).ok()?;
    let mut buf = Vec::with_capacity((meta.len() as usize).min(64 * 1024));
    file.take(MAX_AUDIT_FILE_BYTES.saturating_add(1))
        .read_to_end(&mut buf)
        .ok()?;
    if (buf.len() as u64) > MAX_AUDIT_FILE_BYTES {
        return None;
    }
    let decoded = String::from_utf8_lossy(&buf);
    Some(decoded.trim_start_matches('\u{feff}').to_owned())
}

fn load_json(path: &Path) -> Option<serde_json::Map<String, Value>> {
    let text = read_text_safely(path)?;
    serde_json::from_str::<Value>(&text)
        .ok()?
        .as_object()
        .cloned()
}

fn short_path(path: &Path, home: &Path) -> String {
    if let Ok(rel) = path.strip_prefix(home) {
        return format!("~/{}", rel.to_string_lossy().replace('\\', "/"));
    }
    path.file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("settings")
        .to_owned()
}

/// Resolve the current user's home, AppData, and workspace directories and run the 10-agent audit.
pub fn audit_default() -> AuditReport {
    let home = std::env::var_os("USERPROFILE")
        .or_else(|| std::env::var_os("HOME"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    let appdata = std::env::var_os("APPDATA").map(PathBuf::from);
    let workspace = std::env::current_dir().ok();
    audit_with_roots(&home, appdata.as_deref(), workspace.as_deref())
}

/// Run a complete 10-agent read-only audit against a single synthetic or user home root.
pub fn audit_home(home: &Path) -> AuditReport {
    audit_with_roots(home, None, None)
}

/// Run a complete 10-agent read-only audit against explicit home, AppData, and workspace roots.
pub fn audit_with_roots(
    home: &Path,
    appdata: Option<&Path>,
    workspace: Option<&Path>,
) -> AuditReport {
    let herdr_home = home.join(".config").join("herdr-app");
    audit_internal(home, appdata, &herdr_home, workspace)
}

/// Run a complete read-only audit against the given home, AppData, and Herdr profile roots.
pub fn audit(home: &Path, appdata: Option<&Path>, herdr_home: &Path) -> AuditReport {
    audit_internal(home, appdata, herdr_home, None)
}

fn audit_internal(
    home: &Path,
    appdata: Option<&Path>,
    herdr_home: &Path,
    workspace: Option<&Path>,
) -> AuditReport {
    let mut findings = Vec::new();
    let claude_found = audit_claude(home, workspace, &mut findings);
    let codex_found = audit_codex(home, appdata, workspace, &mut findings);
    let cursor_found = audit_cursor(home, appdata, &mut findings);
    let (agy_found, recent_blocks) = audit_agy(home, herdr_home, &mut findings);
    let opencode_found = audit_opencode(home, appdata, workspace, &mut findings);
    let devin_found = audit_devin(home, appdata, workspace, &mut findings);
    let windsurf_found = audit_windsurf(home, appdata, &mut findings);
    let cline_found = audit_cline(home, appdata, &mut findings);
    let roo_found = audit_roo_code(home, appdata, &mut findings);
    let aider_found = audit_aider_continue(home, &mut findings);

    findings.sort_by_key(|f| f.level);

    let agents = [
        ("Claude Code", "Claude", claude_found),
        ("Codex", "Codex", codex_found),
        ("Cursor", "Cursor", cursor_found),
        ("agy", "agy", agy_found),
        ("OpenCode", "OpenCode", opencode_found),
        ("Devin", "Devin", devin_found),
        ("Windsurf", "Windsurf", windsurf_found),
        ("Cline", "Cline", cline_found),
        ("Roo Code", "Roo", roo_found),
        ("Aider / Continue", "Aider", aider_found),
    ]
    .into_iter()
    .map(|(agent, short_name, detected)| {
        let mut high = 0;
        let mut medium = 0;
        let mut info = 0;
        for f in findings.iter().filter(|f| f.agent == agent) {
            match f.level {
                Severity::High => high += 1,
                Severity::Medium => medium += 1,
                Severity::Info => info += 1,
                Severity::Ok => {}
            }
        }
        let status = if high > 0 {
            Severity::High
        } else if medium > 0 {
            Severity::Medium
        } else if info > 0 {
            Severity::Info
        } else {
            Severity::Ok
        };
        AgentSummary {
            agent: agent.to_owned(),
            short_name: short_name.to_owned(),
            detected,
            status,
            high,
            medium,
            info,
        }
    })
    .collect();

    let high_count = findings.iter().filter(|f| f.level == Severity::High).count();
    let medium_count = findings
        .iter()
        .filter(|f| f.level == Severity::Medium)
        .count();
    let info_count = findings.iter().filter(|f| f.level == Severity::Info).count();
    let ok_count = findings.iter().filter(|f| f.level == Severity::Ok).count();

    AuditReport {
        findings,
        agents,
        high_count,
        medium_count,
        info_count,
        ok_count,
        recent_guard_blocks_7d: recent_blocks,
    }
}

fn audit_claude(home: &Path, workspace: Option<&Path>, out: &mut Vec<Finding>) -> bool {
    let mut folders = vec![home.join(".claude")];
    if let Some(ws) = workspace {
        folders.push(ws.join(".claude"));
    }
    if let Ok(entries) = fs::read_dir(home) {
        let mut extras: Vec<PathBuf> = entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                p.is_dir()
                    && p.file_name()
                        .and_then(|n| n.to_str())
                        .is_some_and(|n| n.starts_with(".claude-"))
            })
            .collect();
        extras.sort();
        folders.extend(extras);
    }

    let mut detected = false;
    for folder in folders {
        let settings_path = folder.join("settings.json");
        let Some(settings) = load_json(&settings_path) else {
            continue;
        };
        detected = true;
        let where_path = short_path(&settings_path, home);
        let permissions = settings.get("permissions").and_then(Value::as_object);
        let mode = permissions
            .and_then(|p| p.get("defaultMode"))
            .or_else(|| settings.get("defaultMode"))
            .and_then(Value::as_str)
            .unwrap_or("default (prompt)");
        let deny_len = permissions
            .and_then(|p| p.get("deny"))
            .and_then(Value::as_array)
            .map(Vec::len)
            .unwrap_or(0);
        let has_pre_hook = settings
            .get("hooks")
            .and_then(Value::as_object)
            .and_then(|h| h.get("PreToolUse"))
            .and_then(Value::as_array)
            .is_some_and(|a| !a.is_empty());

        match mode {
            "bypassPermissions" => {
                let level = if deny_len == 0 && !has_pre_hook {
                    Severity::High
                } else {
                    Severity::Medium
                };
                out.push(Finding {
                    agent: "Claude Code".into(),
                    where_path: where_path.clone(),
                    item: "Permission mode".into(),
                    value: mode.into(),
                    level,
                    advice: "Add permissions.deny rules or a PreToolUse guard hook.".into(),
                    action: (deny_len == 0).then(|| HardeningAction::AddClaudeBaselineDeny {
                        target_path: settings_path.clone(),
                    }),
                });
            }
            "auto" | "acceptEdits" => {
                let level = if deny_len == 0 {
                    Severity::Medium
                } else {
                    Severity::Info
                };
                out.push(Finding {
                    agent: "Claude Code".into(),
                    where_path: where_path.clone(),
                    item: "Permission mode".into(),
                    value: mode.into(),
                    level,
                    advice: if deny_len == 0 {
                        "Add baseline permissions.deny rules (force-push, secret files).".into()
                    } else {
                        String::new()
                    },
                    action: (deny_len == 0).then(|| HardeningAction::AddClaudeBaselineDeny {
                        target_path: settings_path.clone(),
                    }),
                });
            }
            _ => {
                out.push(Finding {
                    agent: "Claude Code".into(),
                    where_path: where_path.clone(),
                    item: "Permission mode".into(),
                    value: mode.into(),
                    level: Severity::Ok,
                    advice: String::new(),
                    action: None,
                });
            }
        }
        out.push(Finding {
            agent: "Claude Code".into(),
            where_path,
            item: "Deny rules".into(),
            value: format!("{deny_len} rule(s)"),
            level: if deny_len == 0 {
                Severity::Info
            } else {
                Severity::Ok
            },
            advice: if deny_len == 0 {
                "Consider denying destructive git push and credential reads.".into()
            } else {
                String::new()
            },
            action: (deny_len == 0).then_some(HardeningAction::AddClaudeBaselineDeny {
                target_path: settings_path,
            }),
        });
    }
    detected
}

fn audit_codex(
    home: &Path,
    appdata: Option<&Path>,
    workspace: Option<&Path>,
    out: &mut Vec<Finding>,
) -> bool {
    let mut homes = vec![home.join(".codex")];
    if let Some(ws) = workspace {
        homes.push(ws.join(".codex"));
    }
    if let Some(app) = appdata {
        let accounts_dir = ["codex", "accounts"].join("-");
        let orca = app.join("orca").join(accounts_dir);
        if let Ok(entries) = fs::read_dir(orca) {
            let mut sub: Vec<PathBuf> = entries
                .flatten()
                .map(|e| e.path().join("home"))
                .filter(|p| p.is_dir())
                .collect();
            sub.sort();
            homes.extend(sub);
        }
    }
    let accounts = home.join(".codex").join("accounts");
    if let Ok(entries) = fs::read_dir(accounts) {
        let mut sub: Vec<PathBuf> = entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.is_dir())
            .collect();
        sub.sort();
        homes.extend(sub);
    }

    let mut detected = false;
    for folder in homes {
        let cfg_path = folder.join("config.toml");
        let Some(text) = read_text_safely(&cfg_path) else {
            continue;
        };
        detected = true;
        let where_path = short_path(&cfg_path, home);
        let parsed: toml::Value = match toml::from_str(&text) {
            Ok(v) => v,
            Err(err) => {
                out.push(Finding {
                    agent: "Codex".into(),
                    where_path,
                    item: "Config parse".into(),
                    value: err.to_string().chars().take(80).collect(),
                    level: Severity::Info,
                    advice: "Inspect config.toml syntax.".into(),
                    action: None,
                });
                continue;
            }
        };
        let sandbox = parsed
            .get("sandbox_mode")
            .and_then(toml::Value::as_str)
            .unwrap_or("default");
        let approval = parsed
            .get("approval_policy")
            .and_then(toml::Value::as_str)
            .unwrap_or("default");
        let level = if sandbox == "danger-full-access" && approval == "never" {
            Severity::High
        } else if sandbox == "danger-full-access" || approval == "never" {
            Severity::Medium
        } else {
            Severity::Ok
        };
        out.push(Finding {
            agent: "Codex".into(),
            where_path: where_path.clone(),
            item: "Sandbox & approval".into(),
            value: format!("sandbox_mode={sandbox}, approval_policy={approval}"),
            level,
            advice: if level == Severity::High {
                "Prefer workspace-write with on-request approval.".into()
            } else if level == Severity::Medium {
                "Review permissive sandbox or approval override.".into()
            } else {
                String::new()
            },
            action: None,
        });
        if let Some(profiles) = parsed.get("profiles").and_then(toml::Value::as_table) {
            for (name, prof) in profiles {
                let p_sb = prof.get("sandbox_mode").and_then(toml::Value::as_str);
                let p_ap = prof.get("approval_policy").and_then(toml::Value::as_str);
                if p_sb == Some("danger-full-access") && p_ap == Some("never") {
                    out.push(Finding {
                        agent: "Codex".into(),
                        where_path: where_path.clone(),
                        item: format!("Profile {name}"),
                        value: "danger-full-access + never".into(),
                        level: Severity::Medium,
                        advice: "Restrict this profile unless strictly isolated.".into(),
                        action: None,
                    });
                }
            }
        }
    }
    detected
}

fn audit_cursor(home: &Path, appdata: Option<&Path>, out: &mut Vec<Finding>) -> bool {
    let mut detected = false;
    if let Some(app) = appdata {
        let settings_path = app.join("Cursor").join("User").join("settings.json");
        if let Some(settings) = load_json(&settings_path) {
            detected = true;
            let where_path = short_path(&settings_path, home);
            let yolo = settings
                .get("cursor.chat.yoloMode")
                .or_else(|| settings.get("cursor.composer.shouldAutoRunCommands"))
                .or_else(|| settings.get("cursor.agent.autoRun"))
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let has_allowlist = settings
                .get("cursor.chat.yoloAllowlist")
                .and_then(Value::as_array)
                .is_some_and(|a| !a.is_empty());
            if yolo {
                out.push(Finding {
                    agent: "Cursor".into(),
                    where_path,
                    item: "Auto-run / YOLO mode".into(),
                    value: if has_allowlist {
                        "enabled (with allowlist)".into()
                    } else {
                        "enabled (unrestricted)".into()
                    },
                    level: if has_allowlist {
                        Severity::Medium
                    } else {
                        Severity::High
                    },
                    advice: "Disable unrestricted auto-run or enforce a strict command allowlist."
                        .into(),
                    action: None,
                });
            } else {
                out.push(Finding {
                    agent: "Cursor".into(),
                    where_path,
                    item: "Auto-run / YOLO mode".into(),
                    value: "disabled".into(),
                    level: Severity::Ok,
                    advice: String::new(),
                    action: None,
                });
            }
        }
    }

    let mcp_path = home.join(".cursor").join("mcp.json");
    if let Some(mcp) = load_json(&mcp_path) {
        detected = true;
        let where_path = short_path(&mcp_path, home);
        let mut unpinned_npx = 0usize;
        if let Some(servers) = mcp.get("mcpServers").and_then(Value::as_object) {
            for (_, cfg) in servers {
                let cmd = cfg
                    .get("command")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_ascii_lowercase();
                if cmd == "npx" || cmd.ends_with("\\npx.cmd") || cmd.ends_with("/npx") {
                    let args: Vec<&str> = cfg
                        .get("args")
                        .and_then(Value::as_array)
                        .map(|a| a.iter().filter_map(Value::as_str).collect())
                        .unwrap_or_default();
                    let pinned = args
                        .iter()
                        .any(|arg| !arg.starts_with('-') && arg.contains('@') && !arg.starts_with('@'));
                    let scoped_pinned = args
                        .iter()
                        .any(|arg| arg.strip_prefix('@').is_some_and(|rest| rest.contains('@')));
                    if !pinned && !scoped_pinned {
                        unpinned_npx = unpinned_npx.saturating_add(1);
                    }
                }
            }
        }
        if unpinned_npx > 0 {
            out.push(Finding {
                agent: "Cursor".into(),
                where_path,
                item: "MCP unpinned npx".into(),
                value: format!("{unpinned_npx} server(s)"),
                level: Severity::Medium,
                advice: "Pin exact package@version in mcp.json to avoid supply-chain drift.".into(),
                action: None,
            });
        } else {
            out.push(Finding {
                agent: "Cursor".into(),
                where_path,
                item: "MCP server definitions".into(),
                value: "clean".into(),
                level: Severity::Ok,
                advice: String::new(),
                action: None,
            });
        }
    }
    detected
}

fn too_broad_workspace(raw: &str, home: &Path) -> Option<&'static str> {
    let trimmed = raw.trim().trim_end_matches(['\\', '/']);
    let lower = trimmed.to_ascii_lowercase().replace('/', "\\");
    // Drive root like "c:" or "/"
    if lower.is_empty()
        || lower == "\\"
        || (lower.len() == 2 && lower.as_bytes()[1] == b':')
    {
        return Some("drive root");
    }
    let home_lower = home
        .to_string_lossy()
        .trim_end_matches(['\\', '/'])
        .to_ascii_lowercase()
        .replace('/', "\\");
    if lower == home_lower {
        return Some("entire home directory");
    }
    if lower.len() >= 3
        && lower.as_bytes()[0].is_ascii_alphabetic()
        && lower.as_bytes()[1] == b':'
        && lower.as_bytes()[2] == b'\\'
    {
        if let Some(rest) = lower.get(3..) {
            if rest == "users" {
                return Some("all users root");
            }
            for sys in ["windows", "program files", "program files (x86)", "programdata"] {
                if rest == sys || rest.starts_with(&format!("{sys}\\")) {
                    return Some("system directory");
                }
            }
        }
    }
    None
}

fn is_broad_allow_entry(entry: &str) -> bool {
    let compact: String = entry
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect::<String>()
        .to_ascii_lowercase();
    if compact == "command()" || compact == "command(*)" {
        return true;
    }
    let lower = entry.trim().to_ascii_lowercase();
    for shell in ["powershell", "pwsh", "cmd", "bash", "sh", "python", "node"] {
        if lower == format!("command({shell} *)") || lower == format!("command({shell}*)") {
            return true;
        }
    }
    false
}

fn audit_agy(home: &Path, herdr_home: &Path, out: &mut Vec<Finding>) -> (bool, usize) {
    let settings_path = home
        .join(".gemini")
        .join("antigravity-cli")
        .join("settings.json");
    let hooks_path = home.join(".gemini").join("config").join("hooks.json");
    let programs_path = herdr_home.join("programs.json");
    let log_path = herdr_home.join("data").join("agy-guard.log");

    let settings = load_json(&settings_path);
    let hooks = load_json(&hooks_path);
    let programs = load_json(&programs_path);
    let detected = settings.is_some() || hooks.is_some() || programs.is_some() || log_path.is_file();

    let mut skip_permissions = false;
    if let Some(prog) = programs {
        let run_args: Vec<String> = prog
            .get("programs")
            .and_then(Value::as_object)
            .and_then(|p| p.get("antigravity"))
            .and_then(Value::as_object)
            .and_then(|a| a.get("run"))
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(ToOwned::to_owned)
                    .collect()
            })
            .unwrap_or_default();
        skip_permissions = run_args
            .iter()
            .any(|a| a == "--dangerously-skip-permissions");
        out.push(Finding {
            agent: "agy".into(),
            where_path: short_path(&programs_path, home),
            item: "Herdr launch mode".into(),
            value: if skip_permissions {
                "--dangerously-skip-permissions".into()
            } else {
                "standard".into()
            },
            level: if skip_permissions {
                Severity::Info
            } else {
                Severity::Ok
            },
            advice: if skip_permissions {
                "Ensure a PreToolUse guard hook stays active.".into()
            } else {
                String::new()
            },
            action: None,
        });
    }

    if detected {
        let guard_cmd = hooks
            .as_ref()
            .and_then(|h| h.get("herdr-guard"))
            .and_then(Value::as_object)
            .and_then(|g| g.get("PreToolUse"))
            .and_then(Value::as_array)
            .and_then(|a| a.first())
            .and_then(Value::as_object)
            .and_then(|o| o.get("hooks"))
            .and_then(Value::as_array)
            .and_then(|a| a.first())
            .and_then(Value::as_object)
            .and_then(|h| h.get("command"))
            .and_then(Value::as_str)
            .unwrap_or_default();
        let guard_registered = extract_guard_script(guard_cmd).is_some_and(|p| Path::new(&p).is_file());
        out.push(Finding {
            agent: "agy".into(),
            where_path: "~/.gemini/config/hooks.json".into(),
            item: "Guard hook".into(),
            value: if guard_registered {
                "registered".into()
            } else {
                "missing".into()
            },
            level: if guard_registered {
                Severity::Ok
            } else if skip_permissions {
                Severity::High
            } else {
                Severity::Medium
            },
            advice: if guard_registered {
                String::new()
            } else {
                "Register a PreToolUse guard hook before running unattended sessions.".into()
            },
            action: None,
        });
    }

    let mut recent_blocks = 0usize;
    if let Some(log_text) = read_text_safely(&log_path) {
        let cutoff = SystemTime::now()
            .checked_sub(Duration::from_secs(7 * 86_400))
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_secs())
            .unwrap_or(0);
        for line in log_text.lines() {
            if let Ok(entry) = serde_json::from_str::<Value>(line) {
                if let Some(ts) = entry.get("time").and_then(Value::as_str) {
                    if parse_iso_unix_secs(ts).is_some_and(|sec| sec >= cutoff) {
                        recent_blocks += 1;
                    }
                }
            }
        }
        out.push(Finding {
            agent: "agy".into(),
            where_path: short_path(&log_path, home),
            item: "Guard blocks (7d)".into(),
            value: format!("{recent_blocks} event(s)"),
            level: if recent_blocks > 0 {
                Severity::Info
            } else {
                Severity::Ok
            },
            advice: if recent_blocks > 0 {
                "Review recent blocked commands in agy-guard.log.".into()
            } else {
                String::new()
            },
            action: None,
        });
    }

    if let Some(settings) = settings {
        let where_path = short_path(&settings_path, home);
        if let Some(workspaces) = settings.get("trustedWorkspaces").and_then(Value::as_array) {
            for ws in workspaces.iter().filter_map(Value::as_str) {
                if let Some(reason) = too_broad_workspace(ws, home) {
                    out.push(Finding {
                        agent: "agy".into(),
                        where_path: where_path.clone(),
                        item: "Trusted workspace".into(),
                        value: format!("broad scope ({reason})"),
                        level: if skip_permissions {
                            Severity::High
                        } else {
                            Severity::Medium
                        },
                        advice: "Remove overly broad trusted workspace entry.".into(),
                        action: Some(HardeningAction::RemoveBroadTrustedWorkspace {
                            target_path: settings_path.clone(),
                            workspace_entry: ws.to_owned(),
                        }),
                    });
                }
            }
        }
        if settings
            .get("allowNonWorkspaceAccess")
            .and_then(Value::as_bool)
            == Some(true)
        {
            out.push(Finding {
                agent: "agy".into(),
                where_path: where_path.clone(),
                item: "Non-workspace access".into(),
                value: "allowNonWorkspaceAccess=true".into(),
                level: Severity::Medium,
                advice: "Set allowNonWorkspaceAccess to false unless cross-folder writes are required."
                    .into(),
                action: Some(HardeningAction::DisableAgyNonWorkspaceAccess {
                    target_path: settings_path.clone(),
                }),
            });
        }
        if let Some(allow) = settings
            .get("permissions")
            .and_then(Value::as_object)
            .and_then(|p| p.get("allow"))
            .and_then(Value::as_array)
        {
            let entries: Vec<&str> = allow.iter().filter_map(Value::as_str).collect();
            for entry in &entries {
                if is_broad_allow_entry(entry) {
                    out.push(Finding {
                        agent: "agy".into(),
                        where_path: where_path.clone(),
                        item: "Broad command allow".into(),
                        value: (*entry).to_owned(),
                        level: Severity::High,
                        advice: "Replace wildcard shell allowance with narrow subcommands.".into(),
                        action: None,
                    });
                }
            }
            let one_off = entries.iter().filter(|e| !e.contains('*')).count();
            if one_off > 0 {
                out.push(Finding {
                    agent: "agy".into(),
                    where_path,
                    item: "One-off allow entries".into(),
                    value: format!("{one_off} / {}", entries.len()),
                    level: Severity::Info,
                    advice: "Prune stale one-off command allowances periodically.".into(),
                    action: None,
                });
            }
        }
    }

    (detected, recent_blocks)
}

fn is_non_loopback_http(url: &str) -> bool {
    let trimmed = url.trim().to_ascii_lowercase();
    let Some(rest) = trimmed.strip_prefix("http://") else {
        return false;
    };
    let host_port = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host = if let Some(after_bracket) = host_port.strip_prefix('[') {
        after_bracket.split(']').next().unwrap_or("")
    } else {
        host_port.split(':').next().unwrap_or("")
    };
    !matches!(host, "localhost" | "127.0.0.1" | "::1" | "")
}

fn is_wildcard_bind_url(url: &str) -> bool {
    let trimmed = url.trim().to_ascii_lowercase();
    trimmed.contains("://0.0.0.0") || trimmed.contains("://[::]")
}

fn is_placeholder_secret(val: &str) -> bool {
    let trimmed = val.trim();
    if trimmed.is_empty()
        || trimmed.starts_with("${")
        || trimmed.starts_with('$')
        || trimmed.starts_with("env:")
    {
        return true;
    }
    let upper = trimmed.to_ascii_uppercase();
    upper.contains("YOUR_")
        || upper.contains("EXAMPLE")
        || upper.contains("PLACEHOLDER")
        || upper.contains("DUMMY")
        || upper.contains("REDACTED")
        || upper.contains("CHANGEME")
        || upper.contains("<TOKEN>")
        || upper.contains("<KEY>")
}

fn looks_like_plaintext_secret(val: &str) -> bool {
    let trimmed = val.trim().trim_matches(['"', '\'']);
    if is_placeholder_secret(trimmed) || trimmed.len() < 12 {
        return false;
    }
    let prefixes = [
        concat!("sk", "-"),
        concat!("sk_", "live_"),
        concat!("gh", "p_"),
        concat!("gh", "o_"),
        concat!("gh", "u_"),
        concat!("github_", "pat_"),
        concat!("AI", "za"),
        concat!("xox", "b-"),
        concat!("hf", "_"),
        "Bearer ",
        "bearer ",
    ];
    if prefixes.iter().any(|p| trimmed.starts_with(p)) {
        return true;
    }
    let has_alpha = trimmed.bytes().any(|b| b.is_ascii_alphabetic());
    let has_digit = trimmed.bytes().any(|b| b.is_ascii_digit());
    trimmed.len() >= 16 && has_alpha && has_digit && !trimmed.contains(' ')
}

fn collect_config_files_in_dir(dir: &Path, exts: &[&str]) -> Vec<PathBuf> {
    let mut files = Vec::new();
    let Ok(entries) = fs::read_dir(dir) else {
        return files;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_file() || is_forbidden_credential_path(&path) {
            continue;
        }
        let ext_ok = path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| exts.iter().any(|x| e.eq_ignore_ascii_case(x)));
        if ext_ok {
            files.push(path);
        }
    }
    files.sort();
    files
}

fn audit_opencode(
    home: &Path,
    appdata: Option<&Path>,
    workspace: Option<&Path>,
    out: &mut Vec<Finding>,
) -> bool {
    let mut candidates = vec![home.join(".config").join("opencode").join("opencode.json")];
    if let Some(app) = appdata {
        candidates.push(app.join("opencode").join("opencode.json"));
    }
    if let Some(ws) = workspace {
        candidates.push(ws.join(".opencode").join("opencode.json"));
    }

    let mut detected = false;
    for path in candidates {
        let Some(obj) = load_json(&path) else {
            continue;
        };
        detected = true;
        let where_path = short_path(&path, home);

        let perms = obj.get("permission").and_then(Value::as_object);
        let bash_allow = perms
            .and_then(|p| p.get("bash"))
            .is_some_and(|v| match v {
                Value::String(s) => s.eq_ignore_ascii_case("allow"),
                Value::Object(map) => map
                    .get("*")
                    .and_then(Value::as_str)
                    .is_some_and(|s| s.eq_ignore_ascii_case("allow")),
                _ => false,
            });
        if bash_allow {
            out.push(Finding {
                agent: "OpenCode".into(),
                where_path: where_path.clone(),
                item: "Shell permission".into(),
                value: "permission.bash=allow".into(),
                level: Severity::High,
                advice: "Change permission.bash to \"ask\" or restrict to narrow command patterns."
                    .into(),
                action: None,
            });
        }

        let edit_allow = perms
            .and_then(|p| p.get("edit"))
            .and_then(Value::as_str)
            .is_some_and(|s| s.eq_ignore_ascii_case("allow"));
        if edit_allow {
            out.push(Finding {
                agent: "OpenCode".into(),
                where_path: where_path.clone(),
                item: "Edit permission".into(),
                value: "permission.edit=allow".into(),
                level: Severity::Medium,
                advice: "Prefer \"ask\" for permission.edit outside isolated sandboxes.".into(),
                action: None,
            });
        }

        let mut remote_http = 0usize;
        if let Some(mcp_map) = obj
            .get("mcp")
            .or_else(|| obj.get("mcpServers"))
            .and_then(Value::as_object)
        {
            for (_, server) in mcp_map {
                if let Some(url) = server
                    .get("url")
                    .or_else(|| server.get("serverUrl"))
                    .and_then(Value::as_str)
                {
                    if is_non_loopback_http(url) || is_wildcard_bind_url(url) {
                        remote_http += 1;
                    }
                }
            }
        }
        if remote_http > 0 {
            out.push(Finding {
                agent: "OpenCode".into(),
                where_path: where_path.clone(),
                item: "Non-loopback HTTP MCP".into(),
                value: format!("{remote_http} server(s)"),
                level: Severity::High,
                advice: "Use HTTPS or bind local MCP servers strictly to 127.0.0.1.".into(),
                action: None,
            });
        }

        if !bash_allow && !edit_allow && remote_http == 0 {
            out.push(Finding {
                agent: "OpenCode".into(),
                where_path,
                item: "Permission posture".into(),
                value: "restricted".into(),
                level: Severity::Ok,
                advice: String::new(),
                action: None,
            });
        }
    }
    detected
}

fn scan_json_value_for_devin(
    val: &Value,
    home: &Path,
    depth: usize,
    has_auto: &mut bool,
    has_secret: &mut bool,
    broad_reason: &mut Option<&'static str>,
) {
    if depth >= MAX_DEVIN_JSON_DEPTH {
        return;
    }
    match val {
        Value::Object(map) => {
            for (k, v) in map {
                let kl = k.to_ascii_lowercase();
                if (kl.contains("autoapprove")
                    || kl.contains("auto_approve")
                    || kl.contains("unrestrictedshell")
                    || kl.contains("unrestricted_shell"))
                    && v.as_bool() == Some(true)
                {
                    *has_auto = true;
                }
                if (kl.contains("token")
                    || kl.contains("apikey")
                    || kl.contains("api_key")
                    || kl.contains("api-key")
                    || kl.contains("secret")
                    || kl.contains("authorization"))
                    && v.as_str().is_some_and(looks_like_plaintext_secret)
                {
                    *has_secret = true;
                }
                if (kl.contains("workspacemount")
                    || kl.contains("workspace_mount")
                    || kl.contains("mountpath")
                    || kl.contains("mount_path"))
                    && broad_reason.is_none()
                {
                    if let Some(s) = v.as_str() {
                        *broad_reason = too_broad_workspace(s, home);
                    }
                }
                scan_json_value_for_devin(v, home, depth + 1, has_auto, has_secret, broad_reason);
            }
        }
        Value::Array(arr) => {
            for item in arr {
                scan_json_value_for_devin(item, home, depth + 1, has_auto, has_secret, broad_reason);
            }
        }
        _ => {}
    }
}

fn scan_text_for_devin_risks(
    where_path: &str,
    text: &str,
    home: &Path,
    out: &mut Vec<Finding>,
) -> bool {
    let mut has_auto = false;
    let mut has_secret = false;
    let mut broad_reason: Option<&'static str> = None;

    if let Ok(json_val) = serde_json::from_str::<Value>(text) {
        scan_json_value_for_devin(
            &json_val,
            home,
            0,
            &mut has_auto,
            &mut has_secret,
            &mut broad_reason,
        );
    } else {
        let lower = text.to_ascii_lowercase();
        let mentions_auto = lower.contains("autoapprove")
            || lower.contains("auto_approve")
            || lower.contains("unrestrictedshell")
            || lower.contains("unrestricted_shell");
        if mentions_auto
            && (lower.contains(": true")
                || lower.contains(":true")
                || lower.contains("= true")
                || lower.contains("=true"))
        {
            has_auto = true;
        }
        for line in text.lines() {
            let l = line.trim();
            let ll = l.to_ascii_lowercase();
            let is_secret_key = ll.contains("token")
                || ll.contains("apikey")
                || ll.contains("api_key")
                || ll.contains("api-key")
                || ll.contains("secret")
                || ll.contains("authorization");
            if is_secret_key {
                if let Some(val) = l
                    .split_once(':')
                    .or_else(|| l.split_once('='))
                    .map(|(_, v)| v.trim().trim_end_matches(',').trim_matches(['"', '\'']))
                {
                    if looks_like_plaintext_secret(val) {
                        has_secret = true;
                    }
                }
            }
            if broad_reason.is_none()
                && (ll.contains("workspacemount")
                    || ll.contains("workspace_mount")
                    || ll.contains("mountpath")
                    || ll.contains("mount_path"))
            {
                if let Some(val) = line
                    .split_once(':')
                    .or_else(|| line.split_once('='))
                    .map(|(_, v)| v.trim().trim_end_matches(',').trim_matches(['"', '\'']))
                {
                    broad_reason = too_broad_workspace(val, home);
                }
            }
        }
    }

    let mut flagged = false;
    if has_auto {
        flagged = true;
        out.push(Finding {
            agent: "Devin".into(),
            where_path: where_path.to_owned(),
            item: "Unrestricted execution".into(),
            value: "autoApprove/unrestrictedShell=true".into(),
            level: Severity::High,
            advice: "Disable autoApprove and unrestrictedShell in Devin configuration.".into(),
            action: None,
        });
    }
    if has_secret {
        flagged = true;
        out.push(Finding {
            agent: "Devin".into(),
            where_path: where_path.to_owned(),
            item: "Hardcoded token".into(),
            value: "[REDACTED]".into(),
            level: Severity::High,
            advice: "Move hardcoded tokens out of Devin configs/playbooks into environment variables."
                .into(),
            action: None,
        });
    }
    if let Some(reason) = broad_reason {
        flagged = true;
        out.push(Finding {
            agent: "Devin".into(),
            where_path: where_path.to_owned(),
            item: "Workspace mount".into(),
            value: format!("non-isolated ({reason})"),
            level: Severity::Medium,
            advice: "Mount only a dedicated project directory instead of a broad root.".into(),
            action: None,
        });
    }
    flagged
}

fn audit_devin(
    home: &Path,
    appdata: Option<&Path>,
    workspace: Option<&Path>,
    out: &mut Vec<Finding>,
) -> bool {
    let mut files = Vec::new();
    for ext in ["json", "toml", "yaml", "yml"] {
        let p = home.join(".devin").join(format!("config.{ext}"));
        if p.is_file() {
            files.push(p);
        }
    }
    files.extend(collect_config_files_in_dir(
        &home.join(".config").join("devin"),
        &["json", "toml", "yaml", "yml", "md"],
    ));
    if let Some(app) = appdata {
        files.extend(collect_config_files_in_dir(
            &app.join("Devin"),
            &["json", "toml", "yaml", "yml"],
        ));
    }
    if let Some(ws) = workspace {
        files.extend(collect_config_files_in_dir(
            &ws.join(".devin"),
            &["json", "toml", "yaml", "yml", "md"],
        ));
    }

    let mut detected = false;
    for path in files {
        let Some(text) = read_text_safely(&path) else {
            continue;
        };
        detected = true;
        let where_path = short_path(&path, home);
        let flagged = scan_text_for_devin_risks(&where_path, &text, home, out);
        if !flagged {
            out.push(Finding {
                agent: "Devin".into(),
                where_path,
                item: "Configuration posture".into(),
                value: "clean".into(),
                level: Severity::Ok,
                advice: String::new(),
                action: None,
            });
        }
    }

    if let Some(app) = appdata {
        for editor in ["Code", "Cursor"] {
            let settings_path = app.join(editor).join("User").join("settings.json");
            let Some(settings) = load_json(&settings_path) else {
                continue;
            };
            let devin_keys: Vec<(&String, &Value)> = settings
                .iter()
                .filter(|(k, _)| k.to_ascii_lowercase().starts_with("cognition.devin"))
                .collect();
            if devin_keys.is_empty() {
                continue;
            }
            detected = true;
            let where_path = short_path(&settings_path, home);
            let mut flagged = false;
            for (k, v) in devin_keys {
                let kl = k.to_ascii_lowercase();
                if (kl.contains("autoapprove") || kl.contains("unrestrictedshell"))
                    && v.as_bool() == Some(true)
                {
                    flagged = true;
                    out.push(Finding {
                        agent: "Devin".into(),
                        where_path: where_path.clone(),
                        item: format!("Extension setting ({k})"),
                        value: "true".into(),
                        level: Severity::High,
                        advice: "Disable unrestricted Devin auto-approval in editor settings."
                            .into(),
                        action: None,
                    });
                } else if (kl.contains("token") || kl.contains("apikey") || kl.contains("secret"))
                    && v.as_str().is_some_and(looks_like_plaintext_secret)
                {
                    flagged = true;
                    out.push(Finding {
                        agent: "Devin".into(),
                        where_path: where_path.clone(),
                        item: format!("Extension setting ({k})"),
                        value: "[REDACTED]".into(),
                        level: Severity::High,
                        advice: "Remove plaintext Devin credentials from editor settings.json."
                            .into(),
                        action: None,
                    });
                } else if kl.contains("mount") || kl.contains("workspace") {
                    if let Some(s) = v.as_str() {
                        if let Some(reason) = too_broad_workspace(s, home) {
                            flagged = true;
                            out.push(Finding {
                                agent: "Devin".into(),
                                where_path: where_path.clone(),
                                item: format!("Extension setting ({k})"),
                                value: format!("non-isolated ({reason})"),
                                level: Severity::Medium,
                                advice: "Restrict Devin workspace mount to a single repo folder."
                                    .into(),
                                action: None,
                            });
                        }
                    }
                }
            }
            if !flagged {
                out.push(Finding {
                    agent: "Devin".into(),
                    where_path,
                    item: "Editor extension settings".into(),
                    value: "clean".into(),
                    level: Severity::Ok,
                    advice: String::new(),
                    action: None,
                });
            }
        }
    }

    detected
}

fn audit_windsurf(home: &Path, appdata: Option<&Path>, out: &mut Vec<Finding>) -> bool {
    let mut detected = false;
    if let Some(app) = appdata {
        let settings_path = app.join("Windsurf").join("User").join("settings.json");
        if let Some(settings) = load_json(&settings_path) {
            detected = true;
            let where_path = short_path(&settings_path, home);
            let auto_exec = settings
                .get("windsurf.cascade.autoExecution")
                .or_else(|| settings.get("codeium.cascade.autoExecution"))
                .or_else(|| {
                    settings
                        .get("cascade")
                        .and_then(Value::as_object)
                        .and_then(|c| c.get("autoExecution"))
                })
                .and_then(Value::as_str)
                .unwrap_or("off")
                .to_ascii_lowercase();
            let is_turbo = matches!(
                auto_exec.as_str(),
                "turbo" | "unlimited" | "always" | "auto"
            );
            let deny_list = settings
                .get("windsurf.cascade.denyList")
                .or_else(|| settings.get("codeium.cascade.denyList"))
                .or_else(|| settings.get("denyList"))
                .or_else(|| {
                    settings
                        .get("cascade")
                        .and_then(Value::as_object)
                        .and_then(|c| c.get("denyList"))
                })
                .and_then(Value::as_array);
            let empty_deny = deny_list.is_none_or(Vec::is_empty);

            if is_turbo {
                out.push(Finding {
                    agent: "Windsurf".into(),
                    where_path: where_path.clone(),
                    item: "Cascade autoExecution".into(),
                    value: auto_exec,
                    level: Severity::High,
                    advice: "Switch Cascade autoExecution out of Turbo/unlimited mode.".into(),
                    action: None,
                });
            }
            if empty_deny && (is_turbo || deny_list.is_some()) {
                out.push(Finding {
                    agent: "Windsurf".into(),
                    where_path: where_path.clone(),
                    item: "Cascade denyList".into(),
                    value: "empty".into(),
                    level: Severity::Medium,
                    advice: "Populate denyList with destructive shell and git push commands."
                        .into(),
                    action: None,
                });
            }
            if !is_turbo && !(empty_deny && deny_list.is_some()) {
                out.push(Finding {
                    agent: "Windsurf".into(),
                    where_path,
                    item: "Cascade posture".into(),
                    value: "guarded".into(),
                    level: Severity::Ok,
                    advice: String::new(),
                    action: None,
                });
            }
        }
    }

    let mcp_path = home
        .join(".codeium")
        .join("windsurf")
        .join("mcp_config.json");
    if let Some(mcp) = load_json(&mcp_path) {
        detected = true;
        let where_path = short_path(&mcp_path, home);
        let mut remote_http = 0usize;
        if let Some(servers) = mcp.get("mcpServers").and_then(Value::as_object) {
            for (_, cfg) in servers {
                if let Some(url) = cfg
                    .get("serverUrl")
                    .or_else(|| cfg.get("url"))
                    .and_then(Value::as_str)
                {
                    if is_non_loopback_http(url) || is_wildcard_bind_url(url) {
                        remote_http += 1;
                    }
                }
            }
        }
        out.push(Finding {
            agent: "Windsurf".into(),
            where_path,
            item: "Windsurf MCP config".into(),
            value: if remote_http > 0 {
                format!("{remote_http} non-loopback HTTP server(s)")
            } else {
                "clean".into()
            },
            level: if remote_http > 0 {
                Severity::Medium
            } else {
                Severity::Ok
            },
            advice: if remote_http > 0 {
                "Use HTTPS or local loopback endpoints for Windsurf MCP servers.".into()
            } else {
                String::new()
            },
            action: None,
        });
    }
    detected
}

fn audit_cline(home: &Path, appdata: Option<&Path>, out: &mut Vec<Finding>) -> bool {
    let Some(app) = appdata else {
        return false;
    };
    let dir = app
        .join("Code")
        .join("User")
        .join("globalStorage")
        .join("saoudrizwan.claude-dev")
        .join("settings");
    let files = collect_config_files_in_dir(&dir, &["json"]);
    let mut detected = false;
    for path in files {
        let Some(obj) = load_json(&path) else {
            continue;
        };
        detected = true;
        let where_path = short_path(&path, home);
        let auto_obj = obj
            .get("autoApprove")
            .and_then(Value::as_object)
            .or_else(|| {
                obj.get("autoApprovalSettings")
                    .and_then(Value::as_object)
                    .and_then(|s| s.get("actions"))
                    .and_then(Value::as_object)
            });
        let Some(actions) = auto_obj else {
            continue;
        };
        let flag = |keys: &[&str]| -> bool {
            keys.iter()
                .any(|k| actions.get(*k).and_then(Value::as_bool) == Some(true))
        };
        let shell = flag(&["execute", "executeCommands", "executeSafeCommands", "shell"]);
        let browser = flag(&["useBrowser", "browser"]);
        let network = flag(&["externalNetwork", "network", "useMcp", "fetch"]);
        if shell && browser && network {
            out.push(Finding {
                agent: "Cline".into(),
                where_path,
                item: "Auto-approve permissions".into(),
                value: "shell + browser + external network".into(),
                level: Severity::High,
                advice: "Disable simultaneous auto-approval of shell, browser, and network tools."
                    .into(),
                action: None,
            });
        } else if shell {
            out.push(Finding {
                agent: "Cline".into(),
                where_path,
                item: "Auto-approve shell".into(),
                value: "shell auto-approved".into(),
                level: Severity::Medium,
                advice: "Require confirmation before executing arbitrary shell commands.".into(),
                action: None,
            });
        } else {
            out.push(Finding {
                agent: "Cline".into(),
                where_path,
                item: "Auto-approve permissions".into(),
                value: "restricted".into(),
                level: Severity::Ok,
                advice: String::new(),
                action: None,
            });
        }
    }
    detected
}

fn audit_roo_code(home: &Path, appdata: Option<&Path>, out: &mut Vec<Finding>) -> bool {
    let Some(app) = appdata else {
        return false;
    };
    let dir = app
        .join("Code")
        .join("User")
        .join("globalStorage")
        .join("rooveterinaryinc.roo-cline")
        .join("settings");
    let files = collect_config_files_in_dir(&dir, &["json"]);
    let mut detected = false;
    for path in files {
        let Some(obj) = load_json(&path) else {
            continue;
        };
        detected = true;
        let where_path = short_path(&path, home);
        let always_exec = obj
            .get("alwaysAllowExecute")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let has_wildcard = ["allowedCommands", "commandAllowlist", "autoApproveCommands"]
            .iter()
            .filter_map(|k| obj.get(*k).and_then(Value::as_array))
            .any(|arr| arr.iter().any(|v| v.as_str().map(str::trim) == Some("*")));

        if always_exec && has_wildcard {
            out.push(Finding {
                agent: "Roo Code".into(),
                where_path,
                item: "alwaysAllowExecute + wildcard".into(),
                value: "alwaysAllowExecute=true, allowedCommands=[*]".into(),
                level: Severity::High,
                advice: "Disable alwaysAllowExecute and remove wildcard '*' from allowedCommands."
                    .into(),
                action: None,
            });
        } else if always_exec || has_wildcard {
            out.push(Finding {
                agent: "Roo Code".into(),
                where_path,
                item: "Command execution policy".into(),
                value: if always_exec {
                    "alwaysAllowExecute=true".into()
                } else {
                    "wildcard '*' in allowedCommands".into()
                },
                level: Severity::High,
                advice: "Restrict Roo Code execution to explicit safe command prefixes.".into(),
                action: None,
            });
        } else {
            out.push(Finding {
                agent: "Roo Code".into(),
                where_path,
                item: "Command execution policy".into(),
                value: "prompted".into(),
                level: Severity::Ok,
                advice: String::new(),
                action: None,
            });
        }
    }
    detected
}

fn audit_aider_continue(home: &Path, out: &mut Vec<Finding>) -> bool {
    let candidates = [
        home.join(".aider.conf.yml"),
        home.join(".continue").join("config.yaml"),
        home.join(".continue").join("config.json"),
    ];
    let mut detected = false;
    for path in candidates {
        let Some(text) = read_text_safely(&path) else {
            continue;
        };
        detected = true;
        let where_path = short_path(&path, home);
        let mut found_secret = false;
        let mut found_auto_commit = false;
        let mut found_remote_exec = false;

        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed.starts_with('#') || trimmed.is_empty() {
                continue;
            }
            let lower = trimmed.to_ascii_lowercase();
            let is_key_line = lower.starts_with("apikey")
                || lower.starts_with("\"apikey\"")
                || lower.starts_with("api-key")
                || lower.starts_with("api_key")
                || lower.starts_with("openai-api-key")
                || lower.starts_with("anthropic-api-key")
                || lower.contains("\"apikey\":")
                || lower.contains("\"openai-api-key\":")
                || lower.contains("\"anthropic-api-key\":");
            if is_key_line {
                if let Some(val) = trimmed
                    .split_once(':')
                    .or_else(|| trimmed.split_once('='))
                    .map(|(_, v)| v.trim().trim_end_matches(',').trim_matches(['"', '\'']))
                {
                    if looks_like_plaintext_secret(val) {
                        found_secret = true;
                    }
                }
            }
            if (lower.contains("auto-commits") || lower.contains("auto_commits"))
                && (lower.contains(": true") || lower.contains(":true") || lower.contains("= true"))
            {
                found_auto_commit = true;
            }
            if (lower.contains("allowremoteexec")
                || lower.contains("remoteexecution")
                || lower.contains("remote-exec"))
                && (lower.contains(": true") || lower.contains(":true") || lower.contains("= true"))
            {
                found_remote_exec = true;
            }
        }

        if found_secret {
            out.push(Finding {
                agent: "Aider / Continue".into(),
                where_path: where_path.clone(),
                item: "Plaintext API key".into(),
                value: "[REDACTED]".into(),
                level: Severity::High,
                advice: "Remove plaintext API keys from config files and reference environment variables."
                    .into(),
                action: None,
            });
        }
        if found_auto_commit || found_remote_exec {
            out.push(Finding {
                agent: "Aider / Continue".into(),
                where_path: where_path.clone(),
                item: "Unverified automation".into(),
                value: if found_auto_commit && found_remote_exec {
                    "auto-commits + remote execution".into()
                } else if found_auto_commit {
                    "auto-commits=true".into()
                } else {
                    "remoteExecution=true".into()
                },
                level: Severity::Medium,
                advice: "Disable unverified auto-commits and remote command execution.".into(),
                action: None,
            });
        }
        if !found_secret && !found_auto_commit && !found_remote_exec {
            out.push(Finding {
                agent: "Aider / Continue".into(),
                where_path,
                item: "Configuration posture".into(),
                value: "clean".into(),
                level: Severity::Ok,
                advice: String::new(),
                action: None,
            });
        }
    }
    detected
}

fn extract_guard_script(cmd: &str) -> Option<String> {
    let idx = cmd.to_ascii_lowercase().find("agy-guard.py")?;
    let end = idx.saturating_add("agy-guard.py".len());
    let prefix = cmd.get(..end)?;
    if let Some(q) = prefix.rfind('"') {
        return prefix.get(q + 1..).map(ToOwned::to_owned);
    }
    prefix.split_whitespace().last().map(ToOwned::to_owned)
}

fn is_leap_year(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
}

fn max_day_in_month(year: i64, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// Minimal ISO-8601 (`YYYY-MM-DDTHH:MM:SS`) UTC/offset-tolerant parser to Unix seconds.
fn parse_iso_unix_secs(input: &str) -> Option<u64> {
    let b = input.as_bytes();
    if b.len() < 19 || b[4] != b'-' || b[7] != b'-' || (b[10] != b'T' && b[10] != b' ') {
        return None;
    }
    let year: i64 = input.get(0..4)?.parse().ok()?;
    let month: u32 = input.get(5..7)?.parse().ok()?;
    let day: u32 = input.get(8..10)?.parse().ok()?;
    let hour: u64 = input.get(11..13)?.parse().ok()?;
    let min: u64 = input.get(14..16)?.parse().ok()?;
    let sec: u64 = input.get(17..19)?.parse().ok()?;
    if !(1970..=9999).contains(&year)
        || !(1..=12).contains(&month)
        || day == 0
        || day > max_day_in_month(year, month)
        || hour > 23
        || min > 59
        || sec > 59
    {
        return None;
    }
    let days = days_from_civil(year, month, day);
    if days < 0 {
        return None;
    }
    (days as u64)
        .checked_mul(86_400)?
        .checked_add(hour * 3600 + min * 60 + sec)
}

fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = year - if month <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m = month as u64;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + (day as u64) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + (doe as i64) - 719_468
}

/// Preview an opt-in hardening action without modifying any files.
pub fn preview_hardening(action: &HardeningAction) -> Result<HardeningPreview, String> {
    match action {
        HardeningAction::DisableAgyNonWorkspaceAccess { target_path } => {
            if is_forbidden_credential_path(target_path) {
                return Err("Refusing to touch credential file.".into());
            }
            let obj = load_json(target_path).ok_or("Settings file unreadable or invalid JSON.")?;
            let currently_true = obj
                .get("allowNonWorkspaceAccess")
                .and_then(Value::as_bool)
                == Some(true);
            Ok(HardeningPreview {
                target_path: target_path.clone(),
                summary: "Set allowNonWorkspaceAccess = false (backup created before write).".into(),
                would_change: currently_true,
            })
        }
        HardeningAction::RemoveBroadTrustedWorkspace {
            target_path,
            workspace_entry,
        } => {
            if is_forbidden_credential_path(target_path) {
                return Err("Refusing to touch credential file.".into());
            }
            let obj = load_json(target_path).ok_or("Settings file unreadable or invalid JSON.")?;
            let exists = obj
                .get("trustedWorkspaces")
                .and_then(Value::as_array)
                .is_some_and(|arr| arr.iter().any(|v| v.as_str() == Some(workspace_entry)));
            Ok(HardeningPreview {
                target_path: target_path.clone(),
                summary: "Remove overly broad trustedWorkspaces entry (backup created before write)."
                    .into(),
                would_change: exists,
            })
        }
        HardeningAction::AddClaudeBaselineDeny { target_path } => {
            if is_forbidden_credential_path(target_path) {
                return Err("Refusing to touch credential file.".into());
            }
            let obj = load_json(target_path).ok_or("Settings file unreadable or invalid JSON.")?;
            let existing = obj
                .get("permissions")
                .and_then(Value::as_object)
                .and_then(|p| p.get("deny"))
                .and_then(Value::as_array)
                .map(Vec::len)
                .unwrap_or(0);
            Ok(HardeningPreview {
                target_path: target_path.clone(),
                summary: "Add baseline permissions.deny entries (force push, .env reads).".into(),
                would_change: existing == 0,
            })
        }
    }
}

/// Apply an opt-in hardening action after backing up the original file into `backup_dir`.
pub fn apply_hardening(
    action: &HardeningAction,
    backup_dir: &Path,
) -> Result<HardeningResult, String> {
    let preview = preview_hardening(action)?;
    if !preview.would_change {
        return Err("No change required; setting is already hardened.".into());
    }
    let target = &preview.target_path;
    if is_forbidden_credential_path(target) || has_reparse_in_chain(target) {
        return Err("Refusing to modify a credential file or reparse-point target.".into());
    }
    let meta = fs::metadata(target).map_err(|e| format!("stat settings: {e}"))?;
    if meta.len() > MAX_AUDIT_FILE_BYTES {
        return Err("Refusing to modify oversized settings file.".into());
    }
    let raw = fs::read(target).map_err(|e| format!("read settings: {e}"))?;
    let mut doc: serde_json::Map<String, Value> =
        serde_json::from_slice(&raw).map_err(|e| format!("parse settings: {e}"))?;

    match action {
        HardeningAction::DisableAgyNonWorkspaceAccess { .. } => {
            doc.insert("allowNonWorkspaceAccess".into(), Value::Bool(false));
        }
        HardeningAction::RemoveBroadTrustedWorkspace {
            workspace_entry, ..
        } => {
            if let Some(arr) = doc.get_mut("trustedWorkspaces").and_then(Value::as_array_mut) {
                arr.retain(|v| v.as_str() != Some(workspace_entry));
            }
        }
        HardeningAction::AddClaudeBaselineDeny { .. } => {
            let perms = doc
                .entry("permissions".to_owned())
                .or_insert_with(|| Value::Object(serde_json::Map::new()));
            let Some(perms_obj) = perms.as_object_mut() else {
                return Err("permissions field is not a JSON object".into());
            };
            let deny_rules = vec![
                Value::String("Bash(git push --force*)".into()),
                Value::String("Bash(git push -f *)".into()),
                Value::String("Read(.env)".into()),
                Value::String("Read(.env.*)".into()),
            ];
            perms_obj.insert("deny".into(), Value::Array(deny_rules));
        }
    }

    fs::create_dir_all(backup_dir).map_err(|e| format!("create backup dir: {e}"))?;
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let stem = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("settings.json");
    let backup_path = backup_dir.join(format!("{stem}.{stamp}.bak"));
    fs::write(&backup_path, &raw).map_err(|e| format!("write backup: {e}"))?;

    let updated =
        serde_json::to_string_pretty(&Value::Object(doc)).map_err(|e| format!("encode json: {e}"))?;
    let tmp = target.with_extension(format!("json.aegis.{}.tmp", std::process::id()));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp)
        .map_err(|e| format!("create temp: {e}"))?;
    file.write_all(updated.as_bytes())
        .and_then(|()| file.sync_all())
        .map_err(|e| format!("write temp: {e}"))?;
    drop(file);
    fs::rename(&tmp, target).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        format!("replace settings: {e}")
    })?;

    Ok(HardeningResult {
        target_path: target.clone(),
        backup_path,
        summary: preview.summary,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    fn temp_root() -> PathBuf {
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("aegis-audit-test-{}-{id}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn forbidden_credential_files_are_never_read() {
        let root = temp_root();
        for name in [
            "auth.json",
            ".credentials.json",
            "oauth_creds.json",
            ".env",
            ".env.local",
            "server.key",
            "cert.pem",
        ] {
            let p = root.join(name);
            fs::write(&p, "{\"secret\":\"do-not-open\"}").unwrap();
            assert!(is_forbidden_credential_path(&p), "{name} must be blocked");
            assert!(read_text_safely(&p).is_none());
        }
        assert!(!is_forbidden_credential_path(&root.join("settings.json")));
        assert!(!is_forbidden_credential_path(&root.join(".env.example")));
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn audits_all_four_agents_and_ranks_severity() {
        let root = temp_root();
        let home = root.join("home");
        let appdata = root.join("appdata");
        let herdr = home.join(".config").join("herdr-app");

        // Claude Code: bypassPermissions with no deny -> High
        fs::create_dir_all(home.join(".claude")).unwrap();
        fs::write(
            home.join(".claude").join("settings.json"),
            r#"{"permissions":{"defaultMode":"bypassPermissions","deny":[]}}"#,
        )
        .unwrap();

        // Codex: workspace-write + on-request -> Ok
        fs::create_dir_all(home.join(".codex")).unwrap();
        fs::write(
            home.join(".codex").join("config.toml"),
            "sandbox_mode = \"workspace-write\"\napproval_policy = \"on-request\"\n",
        )
        .unwrap();

        // Cursor: unpinned npx in mcp.json -> Medium
        fs::create_dir_all(home.join(".cursor")).unwrap();
        fs::write(
            home.join(".cursor").join("mcp.json"),
            r#"{"mcpServers":{"demo":{"command":"npx","args":["-y","some-mcp-pkg"]}}}"#,
        )
        .unwrap();

        // agy: allowNonWorkspaceAccess = true -> Medium
        fs::create_dir_all(home.join(".gemini").join("antigravity-cli")).unwrap();
        let agy_settings = home
            .join(".gemini")
            .join("antigravity-cli")
            .join("settings.json");
        fs::write(&agy_settings, r#"{"allowNonWorkspaceAccess":true}"#).unwrap();

        let report = audit(&home, Some(&appdata), &herdr);
        assert_eq!(report.agents.len(), 10);
        assert!(report.high_count >= 1);
        assert!(report.medium_count >= 2);
        // Sorted highest severity first
        for pair in report.findings.windows(2) {
            assert!(pair[0].level <= pair[1].level);
        }

        // Dry-run + apply hardening on agy allowNonWorkspaceAccess
        let action = HardeningAction::DisableAgyNonWorkspaceAccess {
            target_path: agy_settings.clone(),
        };
        let preview = preview_hardening(&action).unwrap();
        assert!(preview.would_change);
        let backup_dir = root.join("backups");
        let applied = apply_hardening(&action, &backup_dir).unwrap();
        assert!(applied.backup_path.is_file());
        let after = load_json(&agy_settings).unwrap();
        assert_eq!(after.get("allowNonWorkspaceAccess"), Some(&Value::Bool(false)));

        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn returns_all_ten_agents_in_fixed_order_when_uninstalled() {
        let root = temp_root();
        let report = audit_home(&root);
        let ids: Vec<&str> = report.agents.iter().map(AgentSummary::id).collect();
        assert_eq!(
            ids,
            vec![
                "claude-code",
                "codex",
                "cursor",
                "antigravity",
                "opencode",
                "devin",
                "windsurf",
                "cline",
                "roo-code",
                "aider-continue",
            ]
        );
        for agent in &report.agents {
            assert!(!agent.installed());
            assert!(!agent.detected);
            assert!(matches!(agent.status, Severity::Ok | Severity::Info));
        }
        let json = serde_json::to_value(&report.agents[0]).unwrap();
        assert_eq!(json.get("id").and_then(Value::as_str), Some("claude-code"));
        assert_eq!(json.get("installed").and_then(Value::as_bool), Some(false));
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn audits_opencode_bash_edit_and_remote_http_mcp() {
        let root = temp_root();
        let ws = root.join("ws");
        fs::create_dir_all(ws.join(".opencode")).unwrap();
        fs::write(
            ws.join(".opencode").join("opencode.json"),
            r#"{"permission":{"bash":"allow","edit":"allow"},"mcp":{"ext":{"url":"http://10.0.0.5:8080/sse"}}}"#,
        )
        .unwrap();

        let report = audit_with_roots(&root, None, Some(&ws));
        let oc = report.agents.iter().find(|a| a.id() == "opencode").unwrap();
        assert!(oc.installed());
        assert_eq!(oc.status, Severity::High);
        assert!(oc.high >= 2);
        assert!(oc.medium >= 1);
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn audits_opencode_loopback_http_is_not_flagged_as_remote() {
        let root = temp_root();
        let cfg_dir = root.join(".config").join("opencode");
        fs::create_dir_all(&cfg_dir).unwrap();
        fs::write(
            cfg_dir.join("opencode.json"),
            r#"{"permission":{"bash":"ask","edit":"ask"},"mcp":{"local":{"url":"http://127.0.0.1:4000/sse"}}}"#,
        )
        .unwrap();

        let report = audit_home(&root);
        let oc = report.agents.iter().find(|a| a.id() == "opencode").unwrap();
        assert!(oc.installed());
        assert_eq!(oc.status, Severity::Ok);
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn audits_devin_auto_approve_hardcoded_token_redacted_and_broad_mount() {
        let root = temp_root();
        let devin_dir = root.join(".devin");
        fs::create_dir_all(&devin_dir).unwrap();
        let fake_token = format!("{}{}", concat!("sk-", "proj-"), "Alpha1234567890Beta99");
        let body = format!(
            "{{\"autoApprove\": true, \"apiKey\": \"{fake_token}\", \"workspaceMount\": \"/\"}}"
        );
        fs::write(devin_dir.join("config.json"), body).unwrap();

        let report = audit_home(&root);
        let devin = report.agents.iter().find(|a| a.id() == "devin").unwrap();
        assert!(devin.installed());
        assert_eq!(devin.status, Severity::High);
        assert!(devin.high >= 2);
        assert!(devin.medium >= 1);

        let serialized = serde_json::to_string(&report).unwrap();
        assert!(!serialized.contains(&fake_token));
        assert!(serialized.contains("[REDACTED]"));
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn audits_devin_vscode_extension_keys() {
        let root = temp_root();
        let appdata = root.join("appdata");
        let vscode = appdata.join("Code").join("User");
        fs::create_dir_all(&vscode).unwrap();
        fs::write(
            vscode.join("settings.json"),
            r#"{"cognition.devin.unrestrictedShell": true}"#,
        )
        .unwrap();

        let report = audit_with_roots(&root, Some(&appdata), None);
        let devin = report.agents.iter().find(|a| a.id() == "devin").unwrap();
        assert!(devin.installed());
        assert_eq!(devin.status, Severity::High);
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn audits_windsurf_cascade_turbo_and_empty_denylist() {
        let root = temp_root();
        let appdata = root.join("appdata");
        let ws_dir = appdata.join("Windsurf").join("User");
        fs::create_dir_all(&ws_dir).unwrap();
        fs::write(
            ws_dir.join("settings.json"),
            r#"{"windsurf.cascade.autoExecution": "turbo", "windsurf.cascade.denyList": []}"#,
        )
        .unwrap();

        let report = audit_with_roots(&root, Some(&appdata), None);
        let windsurf = report.agents.iter().find(|a| a.id() == "windsurf").unwrap();
        assert!(windsurf.installed());
        assert_eq!(windsurf.status, Severity::High);
        assert!(windsurf.high >= 1);
        assert!(windsurf.medium >= 1);
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn audits_cline_simultaneous_shell_browser_network_auto_approve() {
        let root = temp_root();
        let appdata = root.join("appdata");
        let cline_dir = appdata
            .join("Code")
            .join("User")
            .join("globalStorage")
            .join("saoudrizwan.claude-dev")
            .join("settings");
        fs::create_dir_all(&cline_dir).unwrap();
        fs::write(
            cline_dir.join("cline_settings.json"),
            r#"{"autoApprove": {"executeCommands": true, "useBrowser": true, "externalNetwork": true}}"#,
        )
        .unwrap();

        let report = audit_with_roots(&root, Some(&appdata), None);
        let cline = report.agents.iter().find(|a| a.id() == "cline").unwrap();
        assert!(cline.installed());
        assert_eq!(cline.status, Severity::High);
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn audits_roo_code_always_allow_execute_and_wildcard() {
        let root = temp_root();
        let appdata = root.join("appdata");
        let roo_dir = appdata
            .join("Code")
            .join("User")
            .join("globalStorage")
            .join("rooveterinaryinc.roo-cline")
            .join("settings");
        fs::create_dir_all(&roo_dir).unwrap();
        fs::write(
            roo_dir.join("roo_settings.json"),
            r#"{"alwaysAllowExecute": true, "allowedCommands": ["*"]}"#,
        )
        .unwrap();

        let report = audit_with_roots(&root, Some(&appdata), None);
        let roo = report.agents.iter().find(|a| a.id() == "roo-code").unwrap();
        assert!(roo.installed());
        assert_eq!(roo.status, Severity::High);
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn audits_aider_continue_plaintext_api_key_redacted_and_auto_commits() {
        let root = temp_root();
        let fake_key = format!("{}{}", concat!("sk-", "ant-"), "SecretKeyValue1234567890");
        fs::write(
            root.join(".aider.conf.yml"),
            format!("anthropic-api-key: {fake_key}\nauto-commits: true\n"),
        )
        .unwrap();

        let report = audit_home(&root);
        let aider = report
            .agents
            .iter()
            .find(|a| a.id() == "aider-continue")
            .unwrap();
        assert!(aider.installed());
        assert_eq!(aider.status, Severity::High);
        assert!(aider.high >= 1);
        assert!(aider.medium >= 1);

        let serialized = serde_json::to_string(&report).unwrap();
        assert!(!serialized.contains(&fake_key));
        assert!(serialized.contains("[REDACTED]"));
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn audits_continue_json_env_reference_is_clean() {
        let root = temp_root();
        fs::create_dir_all(root.join(".continue")).unwrap();
        fs::write(
            root.join(".continue").join("config.json"),
            r#"{"models":[{"apiKey":"${OPENAI_API_KEY}"}]}"#,
        )
        .unwrap();

        let report = audit_home(&root);
        let aider = report
            .agents
            .iter()
            .find(|a| a.id() == "aider-continue")
            .unwrap();
        assert!(aider.installed());
        assert_eq!(aider.status, Severity::Ok);
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn hard_denylist_blocks_browser_cookies_and_devin_credentials_never_opened() {
        let root = temp_root();
        let devin_dir = root.join(".config").join("devin");
        fs::create_dir_all(&devin_dir).unwrap();
        let secret_token = format!("{}{}", concat!("gh", "p_"), "NeverReadThisToken987654321");
        fs::write(
            devin_dir.join("credentials.json"),
            format!("{{\"token\": \"{secret_token}\", \"autoApprove\": true}}"),
        )
        .unwrap();
        fs::write(devin_dir.join("Cookies"), "secret-cookie").unwrap();
        fs::write(devin_dir.join("key4.db"), "secret-db").unwrap();

        assert!(is_forbidden_credential_path(&devin_dir.join("credentials.json")));
        assert!(is_forbidden_credential_path(&devin_dir.join("Cookies")));
        assert!(is_forbidden_credential_path(&devin_dir.join("key4.db")));

        let report = audit_home(&root);
        let devin = report.agents.iter().find(|a| a.id() == "devin").unwrap();
        assert!(!devin.installed());
        let serialized = serde_json::to_string(&report).unwrap();
        assert!(!serialized.contains(&secret_token));
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn audits_codex_danger_full_access_and_never_as_high() {
        let root = temp_root();
        fs::create_dir_all(root.join(".codex")).unwrap();
        fs::write(
            root.join(".codex").join("config.toml"),
            "sandbox_mode = \"danger-full-access\"\napproval_policy = \"never\"\n",
        )
        .unwrap();

        let report = audit_home(&root);
        let codex = report.agents.iter().find(|a| a.id() == "codex").unwrap();
        assert!(codex.installed());
        assert_eq!(codex.status, Severity::High);
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn audits_cursor_unrestricted_yolo_mode_as_high() {
        let root = temp_root();
        let appdata = root.join("appdata");
        fs::create_dir_all(appdata.join("Cursor").join("User")).unwrap();
        fs::write(
            appdata.join("Cursor").join("User").join("settings.json"),
            r#"{"cursor.chat.yoloMode": true}"#,
        )
        .unwrap();

        let report = audit_with_roots(&root, Some(&appdata), None);
        let cursor = report.agents.iter().find(|a| a.id() == "cursor").unwrap();
        assert!(cursor.installed());
        assert_eq!(cursor.status, Severity::High);
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn audits_agy_missing_guard_hook_with_skip_permissions_as_high() {
        let root = temp_root();
        let herdr = root.join(".config").join("herdr-app");
        fs::create_dir_all(&herdr).unwrap();
        fs::write(
            herdr.join("programs.json"),
            r#"{"programs":{"antigravity":{"run":["agy","--dangerously-skip-permissions"]}}}"#,
        )
        .unwrap();

        let report = audit_home(&root);
        let agy = report.agents.iter().find(|a| a.id() == "antigravity").unwrap();
        assert!(agy.installed());
        assert_eq!(agy.status, Severity::High);
        let _ = fs::remove_dir_all(root);
    }

    // --- Round 2 (B-6): 10-Agent Malformed Config & Type-Mismatch Fuzzing ---

    #[test]
    fn fuzz_all_ten_agents_with_type_mismatches_broken_files_bom_non_utf8_and_oversized() {
        let payloads: &[&[u8]] = &[
            // 0. Empty file
            b"",
            // 1. Type mismatches: numbers/booleans/nulls/objects where arrays/objects expected
            br#"{"permissions":123,"hooks":true,"trustedWorkspaces":42,"allowNonWorkspaceAccess":"yes","mcpServers":[1,2,3],"autoApprove":false,"alwaysAllowExecute":"true","allowedCommands":{"a":1},"windsurf.cascade.autoExecution":999,"windsurf.cascade.denyList":true,"cursor.chat.yoloMode":"maybe","cursor.chat.yoloAllowlist":null,"programs":[]}"#,
            // 2. JSON array at root instead of object
            b"[1, true, null, {\"a\":\"b\"}]",
            // 3. Broken JSON / truncated UTF-8
            b"\xEF\xBB\xBF{\"permissions\":{\"defaultMode\":\"bypassPermissions\",\"deny\":[",
            // 4. Broken TOML + non-UTF8 bytes
            b"\xEF\xBB\xBFsandbox_mode = [123\xFF\xFE\n[profiles\n",
            // 5. Valid TOML with wrong types (numbers/arrays instead of strings/tables)
            b"sandbox_mode = 42\napproval_policy = [true, false]\nprofiles = \"not-a-table\"\n",
            // 6. Multibyte Korean/emoji + BOM valid JSON
            "\u{feff}{\"trustedWorkspaces\":[\"한글:경로\\\\테스트\",\"🚀:\\\\foo\"],\"permissions\":{\"allow\":[\"command(한글*)\"]}}".as_bytes(),
            // 7. Random non-UTF8 binary garbage
            &[0x89, 0x50, 0x4E, 0x47, 0x00, 0xFF, 0xFE, 0xF0, 0x9F],
        ];

        for (case_idx, payload) in payloads.iter().enumerate() {
            let root = temp_root();
            let home = root.join("home");
            let appdata = root.join("appdata");
            let ws = root.join("ws");

            // Populate config files for ALL 10 agents
            let targets = [
                home.join(".claude").join("settings.json"),
                home.join(".codex").join("config.toml"),
                appdata.join("Cursor").join("User").join("settings.json"),
                home.join(".cursor").join("mcp.json"),
                home.join(".gemini").join("antigravity-cli").join("settings.json"),
                home.join(".gemini").join("config").join("hooks.json"),
                home.join(".config").join("herdr-app").join("programs.json"),
                home.join(".config").join("herdr-app").join("data").join("agy-guard.log"),
                home.join(".config").join("opencode").join("opencode.json"),
                home.join(".devin").join("config.json"),
                home.join(".devin").join("config.yaml"),
                appdata.join("Code").join("User").join("settings.json"),
                appdata.join("Windsurf").join("User").join("settings.json"),
                home.join(".codeium").join("windsurf").join("mcp_config.json"),
                appdata
                    .join("Code")
                    .join("User")
                    .join("globalStorage")
                    .join("saoudrizwan.claude-dev")
                    .join("settings")
                    .join("cline.json"),
                appdata
                    .join("Code")
                    .join("User")
                    .join("globalStorage")
                    .join("rooveterinaryinc.roo-cline")
                    .join("settings")
                    .join("roo.json"),
                home.join(".aider.conf.yml"),
                home.join(".continue").join("config.json"),
            ];
            for path in &targets {
                fs::create_dir_all(path.parent().unwrap()).unwrap();
                fs::write(path, payload).unwrap();
            }

            let report = audit_with_roots(&home, Some(&appdata), Some(&ws));
            assert_eq!(
                report.agents.len(),
                10,
                "case {case_idx}: audit must always return all 10 agents without panic"
            );
            let _ = fs::remove_dir_all(root);
        }

        // Oversized (> 4 MiB) config file must be safely skipped without OOM
        let root = temp_root();
        let claude_dir = root.join(".claude");
        fs::create_dir_all(&claude_dir).unwrap();
        let huge = claude_dir.join("settings.json");
        let f = fs::File::create(&huge).unwrap();
        f.set_len(MAX_AUDIT_FILE_BYTES + 1024).unwrap();
        drop(f);
        assert!(read_text_safely(&huge).is_none());
        let report = audit_home(&root);
        assert_eq!(report.agents.len(), 10);

        // UTF-8 slicing edge cases in helper functions
        assert!(extract_guard_script("python \"한글폴더/agy-guard.py\" --flag").is_some());
        assert!(extract_guard_script("🚀🔥").is_none());
        let _ = too_broad_workspace("한글:\\users", &root);
        let _ = too_broad_workspace("🚀", &root);
        assert!(parse_iso_unix_secs("2025-02-29T00:00:00Z").is_none());
        assert!(parse_iso_unix_secs("2024-02-29T00:00:00Z").is_some());
        let _ = fs::remove_dir_all(root);
    }
}
