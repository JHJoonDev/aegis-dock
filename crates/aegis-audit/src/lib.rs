//! Read-only permission auditor for AI coding agents (Claude Code, Codex, Cursor, Antigravity).
//!
//! Security invariant: this crate NEVER opens or reads credential/secret files
//! (`auth.json`, `.credentials.json`, `oauth_creds.json`, `*.pem`, `*.key`, `.env*`).
//! Optional hardening actions require an explicit dry-run preview and create a
//! timestamped backup before atomic replacement.

#![warn(missing_docs)]

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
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

/// Per-agent summary for compact HUD display.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentSummary {
    /// Agent display name.
    pub agent: String,
    /// Short HUD identifier (`Claude`, `Codex`, `Cursor`, `agy`).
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

/// Complete read-only audit snapshot across all 4 agents.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditReport {
    /// Sorted findings (most severe first).
    pub findings: Vec<Finding>,
    /// Fixed 4-agent summary table for HUD and dashboard cards.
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
        "auth.json" | ".credentials.json" | "oauth_creds.json" | "credentials.json" | ".env"
    ) {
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
    if is_forbidden_credential_path(path) || !path.is_file() {
        return None;
    }
    if has_reparse_in_chain(path) {
        return None;
    }
    fs::read_to_string(path).ok()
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

/// Resolve the current user's home and AppData directories and run the 4-agent read-only audit.
pub fn audit_default() -> AuditReport {
    let home = std::env::var_os("USERPROFILE")
        .or_else(|| std::env::var_os("HOME"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    let appdata = std::env::var_os("APPDATA").map(PathBuf::from);
    let herdr_home = home.join(".config").join("herdr-app");
    audit(&home, appdata.as_deref(), &herdr_home)
}

/// Run a complete read-only audit against the given home, AppData, and Herdr profile roots.
pub fn audit(home: &Path, appdata: Option<&Path>, herdr_home: &Path) -> AuditReport {
    let mut findings = Vec::new();
    let claude_found = audit_claude(home, &mut findings);
    let codex_found = audit_codex(home, appdata, &mut findings);
    let cursor_found = audit_cursor(home, appdata, &mut findings);
    let (agy_found, recent_blocks) = audit_agy(home, herdr_home, &mut findings);

    findings.sort_by_key(|f| f.level);

    let agents = [
        ("Claude Code", "Claude", claude_found),
        ("Codex", "Codex", codex_found),
        ("Cursor", "Cursor", cursor_found),
        ("agy", "agy", agy_found),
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

fn audit_claude(home: &Path, out: &mut Vec<Finding>) -> bool {
    let mut folders = vec![home.join(".claude")];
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

fn audit_codex(home: &Path, appdata: Option<&Path>, out: &mut Vec<Finding>) -> bool {
    let mut homes = vec![home.join(".codex")];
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
                    let scoped_pinned = args.iter().any(|arg| {
                        arg.starts_with('@') && arg[1..].contains('@')
                    });
                    if !pinned && !scoped_pinned {
                        unpinned_npx += 1;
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
    if lower.len() >= 3 && lower.as_bytes()[1] == b':' && lower.as_bytes()[2] == b'\\' {
        let rest = &lower[3..];
        if rest == "users" {
            return Some("all users root");
        }
        for sys in ["windows", "program files", "program files (x86)", "programdata"] {
            if rest == sys || rest.starts_with(&format!("{sys}\\")) {
                return Some("system directory");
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

fn extract_guard_script(cmd: &str) -> Option<String> {
    let idx = cmd.to_ascii_lowercase().find("agy-guard.py")?;
    let end = idx + "agy-guard.py".len();
    let prefix = &cmd[..end];
    if let Some(q) = prefix.rfind('"') {
        return Some(prefix[q + 1..].to_owned());
    }
    prefix.split_whitespace().last().map(ToOwned::to_owned)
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
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || hour > 23 || min > 59 || sec > 59 {
        return None;
    }
    let days = days_from_civil(year, month, day);
    if days < 0 {
        return None;
    }
    Some((days as u64) * 86_400 + hour * 3600 + min * 60 + sec)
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
        assert_eq!(report.agents.len(), 4);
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
}
