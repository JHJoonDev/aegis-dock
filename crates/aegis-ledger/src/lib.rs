//! Read-only local multi-agent token, session, active-time, and thrash-loop ledger.
//!
//! Security invariants:
//! - 100% offline and read-only.
//! - Hard Denylist blocks credential, key, `.env*`, and browser cookie/keyring files.
//! - Reparse points / NTFS junctions / symlinks are refused (`FILE_ATTRIBUTE_REPARSE_POINT`).
//! - Per-file 8 MiB read cap prevents unbounded memory growth.
//! - Prompt bodies and raw secrets are NEVER stored or emitted in any report field.

#![warn(missing_docs)]

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_LOG_FILE_BYTES: u64 = 8 * 1024 * 1024;
const EDIT_OSCILLATION_WINDOW_SECS: i64 = 300;
const EDIT_OSCILLATION_THRESHOLD: usize = 6;
const REPEATED_FAILURE_THRESHOLD: usize = 3;

/// Classification of a detected spin-loop / thrash anomaly.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ThrashKind {
    /// Same tool/command failed 3+ consecutive times in one session.
    RepeatedToolFailure,
    /// Same file path written/edited 6+ times within 5 minutes in one session.
    EditOscillation,
}

/// Per-agent aggregated activity and token ledger summary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentLedgerSummary {
    /// Agent display name (`Claude Code`, `Codex`, `Antigravity`, `OpenCode`, `Devin`, ...).
    pub agent: String,
    /// Distinct session files/IDs observed in the window.
    pub sessions: usize,
    /// Total turns / events counted.
    pub turns: usize,
    /// Tokens directly measured from structured `usage` fields.
    pub exact_tokens: u64,
    /// Byte-based (`bytes / 4`) estimated tokens when `usage` metadata is absent.
    pub estimated_tokens: u64,
    /// `exact_tokens + estimated_tokens`.
    pub total_tokens: u64,
    /// `true` when any portion of `total_tokens` came from byte-based estimation.
    pub estimated: bool,
    /// Estimated active coding minutes across sessions.
    pub active_minutes: u64,
    /// Total thrash alerts attributed to this agent.
    pub thrash_count: usize,
}

/// Per-repository aggregated activity summary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepoLedgerSummary {
    /// Sanitized repository basename (never a full personal local path).
    pub repo: String,
    /// Distinct sessions associated with this repository.
    pub sessions: usize,
    /// Total turns associated with this repository.
    pub turns: usize,
    /// Total tokens (exact + estimated).
    pub total_tokens: u64,
    /// Total thrash alerts in this repository.
    pub thrash_count: usize,
}

/// Detected thrash / spin-loop alert (strictly redacted: no prompts or secrets).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThrashAlert {
    /// Anomaly kind.
    pub kind: ThrashKind,
    /// Agent display name.
    pub agent: String,
    /// Redacted short session identifier.
    pub session_id: String,
    /// Tool name or file basename only.
    pub target: String,
    /// Observed consecutive failures or rapid edit count.
    pub count: usize,
    /// Time window in seconds (`0` for consecutive failure streak, `300` for edit oscillation).
    pub window_secs: u64,
    /// Concise, redacted summary containing only tool/basename and count.
    pub summary: String,
}

/// One UTC calendar day bucket for the activity heatmap.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeatmapDay {
    /// Calendar date in `YYYY-MM-DD` (UTC).
    pub date: String,
    /// Distinct sessions active on this date.
    pub sessions: usize,
    /// Total turns recorded on this date.
    pub turns: usize,
    /// Total tokens recorded on this date.
    pub tokens: u64,
    /// Thrash alerts triggered on this date.
    pub thrash_count: usize,
    /// Normalized intensity level (`0..=4`).
    pub level: u8,
}

/// Complete multi-agent activity and thrash ledger report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LedgerReport {
    /// Rolling window length in days.
    pub days: u32,
    /// Total distinct sessions across all agents.
    pub total_sessions: usize,
    /// Total turns across all agents.
    pub total_turns: usize,
    /// Total exact measured tokens.
    pub exact_tokens: u64,
    /// Total byte-estimated tokens.
    pub estimated_tokens: u64,
    /// Combined `exact_tokens + estimated_tokens`.
    pub total_tokens: u64,
    /// `true` if any estimated tokens were included.
    pub has_estimated: bool,
    /// Total estimated active coding minutes.
    pub active_minutes: u64,
    /// Total thrash alerts detected.
    pub thrash_count: usize,
    /// Per-agent breakdown sorted by descending `total_tokens`.
    pub by_agent: Vec<AgentLedgerSummary>,
    /// Per-repository breakdown sorted by descending `total_tokens`.
    pub by_repo: Vec<RepoLedgerSummary>,
    /// Detected spin-loop and edit-oscillation alerts.
    pub thrash_alerts: Vec<ThrashAlert>,
    /// Daily heatmap entries (ascending `YYYY-MM-DD`, length == `days`).
    pub heatmap: Vec<HeatmapDay>,
}

/// Return `true` if `path` matches the Hard Denylist and must NEVER be read.
pub fn is_forbidden_path(path: &Path) -> bool {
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

fn read_bounded_log(path: &Path) -> Option<(String, i64)> {
    if is_forbidden_path(path) || !path.is_file() || has_reparse_in_chain(path) {
        return None;
    }
    let meta = fs::metadata(path).ok()?;
    if meta.len() > MAX_LOG_FILE_BYTES {
        return None;
    }
    let mtime = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let text = fs::read_to_string(path).ok()?;
    Some((text, mtime))
}

/// Analyze local AI coding agent session logs using default environment roots.
pub fn analyze_default(days: u32, extra_roots: &[PathBuf]) -> LedgerReport {
    let home = std::env::var_os("USERPROFILE")
        .or_else(|| std::env::var_os("HOME"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    let appdata = std::env::var_os("APPDATA").map(PathBuf::from);
    let localappdata = std::env::var_os("LOCALAPPDATA").map(PathBuf::from);
    analyze_with_roots(
        &home,
        appdata.as_deref(),
        localappdata.as_deref(),
        days,
        extra_roots,
        None,
    )
}

/// Analyze local AI coding agent session logs under explicit roots with an optional fixed clock.
pub fn analyze_with_roots(
    home: &Path,
    appdata: Option<&Path>,
    localappdata: Option<&Path>,
    days: u32,
    extra_roots: &[PathBuf],
    now_epoch_secs: Option<i64>,
) -> LedgerReport {
    let window_days = days.clamp(1, 365);
    let now_secs = now_epoch_secs.unwrap_or_else(|| {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0)
    });
    let today_day = now_secs.div_euclid(86_400);
    let start_day = today_day - i64::from(window_days - 1);
    let cutoff_secs = start_day * 86_400;

    let mut discovered: Vec<(String, PathBuf)> = Vec::new();
    collect_agent_logs(home, appdata, localappdata, extra_roots, &mut discovered);

    // Deduplicate by path while preserving first matched agent label.
    let mut seen_files = BTreeSet::new();
    let mut unique_files = Vec::new();
    for (agent, path) in discovered {
        if seen_files.insert(path.clone()) {
            unique_files.push((agent, path));
        }
    }

    let mut agent_acc: BTreeMap<String, AgentAcc> = BTreeMap::new();
    let mut repo_acc: BTreeMap<String, RepoAcc> = BTreeMap::new();
    let mut day_acc: BTreeMap<i64, DayAcc> = BTreeMap::new();
    let mut thrash_alerts: Vec<ThrashAlert> = Vec::new();

    for (default_agent, path) in unique_files {
        let Some((text, file_mtime)) = read_bounded_log(&path) else {
            continue;
        };
        let records = parse_records(&text);
        if records.is_empty() {
            continue;
        }

        let session_id = sanitize_session_id(&path);
        let inferred_agent = records
            .iter()
            .find_map(|(val, _)| {
                val.get("agent")
                    .and_then(Value::as_str)
                    .map(normalize_agent_name)
            })
            .unwrap_or_else(|| default_agent.clone());
        let inferred_repo = records
            .iter()
            .find_map(|(val, _)| extract_repo_name(val))
            .or_else(|| infer_repo_from_path(&path))
            .unwrap_or_else(|| "unknown".to_owned());

        let mut session_turns = 0usize;
        let mut session_exact = 0u64;
        let mut session_est = 0u64;
        let mut min_ts: Option<i64> = None;
        let mut max_ts: Option<i64> = None;
        let mut session_days = BTreeSet::new();

        // Thrash tracking per session
        let mut last_failed_tool: Option<String> = None;
        let mut fail_streak = 0usize;
        let mut emitted_fail_targets = BTreeSet::new();
        let mut edit_windows: HashMap<String, VecDeque<i64>> = HashMap::new();
        let mut emitted_edit_targets = BTreeSet::new();
        let mut session_thrash = 0usize;
        let mut last_ts = file_mtime;

        for (val, byte_len) in &records {
            let ts = extract_timestamp(val).unwrap_or(last_ts);
            last_ts = ts;
            if ts < cutoff_secs || ts > now_secs + 86_400 {
                continue;
            }
            let day_num = ts.div_euclid(86_400);
            if day_num < start_day || day_num > today_day {
                continue;
            }

            session_turns += 1;
            min_ts = Some(min_ts.map_or(ts, |m| m.min(ts)));
            max_ts = Some(max_ts.map_or(ts, |m| m.max(ts)));
            session_days.insert(day_num);

            let (exact, est) = extract_tokens(val, *byte_len);
            session_exact = session_exact.saturating_add(exact);
            session_est = session_est.saturating_add(est);

            let d_entry = day_acc.entry(day_num).or_default();
            d_entry.turns += 1;
            d_entry.tokens = d_entry.tokens.saturating_add(exact.saturating_add(est));
            d_entry.sessions.insert(session_id.clone());

            // 1) Repeated tool failure detection
            if let Some((tool_name, failed)) = extract_tool_outcome(val) {
                if failed {
                    if last_failed_tool.as_deref() == Some(tool_name.as_str()) {
                        fail_streak += 1;
                    } else {
                        last_failed_tool = Some(tool_name.clone());
                        fail_streak = 1;
                    }
                    if fail_streak >= REPEATED_FAILURE_THRESHOLD
                        && emitted_fail_targets.insert(tool_name.clone())
                    {
                        session_thrash += 1;
                        d_entry.thrash_count += 1;
                        thrash_alerts.push(ThrashAlert {
                            kind: ThrashKind::RepeatedToolFailure,
                            agent: inferred_agent.clone(),
                            session_id: session_id.clone(),
                            target: tool_name.clone(),
                            count: fail_streak,
                            window_secs: 0,
                            summary: format!(
                                "Tool '{tool_name}' failed {fail_streak} consecutive times."
                            ),
                        });
                    }
                } else {
                    last_failed_tool = None;
                    fail_streak = 0;
                }
            }

            // 2) Edit oscillation detection (6+ edits to same file within 300s)
            if let Some(edited_basename) = extract_edited_file_basename(val) {
                let q = edit_windows.entry(edited_basename.clone()).or_default();
                q.push_back(ts);
                while let Some(&front) = q.front() {
                    if ts - front > EDIT_OSCILLATION_WINDOW_SECS {
                        q.pop_front();
                    } else {
                        break;
                    }
                }
                if q.len() >= EDIT_OSCILLATION_THRESHOLD
                    && emitted_edit_targets.insert(edited_basename.clone())
                {
                    let count = q.len();
                    session_thrash += 1;
                    d_entry.thrash_count += 1;
                    thrash_alerts.push(ThrashAlert {
                        kind: ThrashKind::EditOscillation,
                        agent: inferred_agent.clone(),
                        session_id: session_id.clone(),
                        target: edited_basename.clone(),
                        count,
                        window_secs: EDIT_OSCILLATION_WINDOW_SECS as u64,
                        summary: format!(
                            "File '{edited_basename}' edited {count} times within 5 minutes."
                        ),
                    });
                }
            }
        }

        if session_turns == 0 {
            continue;
        }

        let span_secs = match (min_ts, max_ts) {
            (Some(lo), Some(hi)) if hi > lo => (hi - lo) as u64,
            _ => 60,
        };
        let active_mins = span_secs.div_ceil(60).clamp(1, 8 * 60);

        let a_entry = agent_acc.entry(inferred_agent.clone()).or_default();
        a_entry.sessions += 1;
        a_entry.turns += session_turns;
        a_entry.exact_tokens = a_entry.exact_tokens.saturating_add(session_exact);
        a_entry.estimated_tokens = a_entry.estimated_tokens.saturating_add(session_est);
        a_entry.active_minutes = a_entry.active_minutes.saturating_add(active_mins);
        a_entry.thrash_count += session_thrash;

        let r_entry = repo_acc.entry(inferred_repo).or_default();
        r_entry.sessions += 1;
        r_entry.turns += session_turns;
        r_entry.total_tokens = r_entry
            .total_tokens
            .saturating_add(session_exact.saturating_add(session_est));
        r_entry.thrash_count += session_thrash;
    }

    let mut by_agent: Vec<AgentLedgerSummary> = agent_acc
        .into_iter()
        .map(|(agent, acc)| {
            let total_tokens = acc.exact_tokens.saturating_add(acc.estimated_tokens);
            AgentLedgerSummary {
                agent,
                sessions: acc.sessions,
                turns: acc.turns,
                exact_tokens: acc.exact_tokens,
                estimated_tokens: acc.estimated_tokens,
                total_tokens,
                estimated: acc.estimated_tokens > 0,
                active_minutes: acc.active_minutes,
                thrash_count: acc.thrash_count,
            }
        })
        .collect();
    by_agent.sort_by(|a, b| {
        b.total_tokens
            .cmp(&a.total_tokens)
            .then_with(|| a.agent.cmp(&b.agent))
    });

    let mut by_repo: Vec<RepoLedgerSummary> = repo_acc
        .into_iter()
        .map(|(repo, acc)| RepoLedgerSummary {
            repo,
            sessions: acc.sessions,
            turns: acc.turns,
            total_tokens: acc.total_tokens,
            thrash_count: acc.thrash_count,
        })
        .collect();
    by_repo.sort_by(|a, b| {
        b.total_tokens
            .cmp(&a.total_tokens)
            .then_with(|| a.repo.cmp(&b.repo))
    });

    let max_day_tokens = day_acc.values().map(|d| d.tokens).max().unwrap_or(0);
    let mut heatmap = Vec::with_capacity(window_days as usize);
    for day_num in start_day..=today_day {
        let date = format_utc_date(day_num);
        if let Some(d) = day_acc.get(&day_num) {
            let level = compute_heatmap_level(d.tokens, d.turns, max_day_tokens);
            heatmap.push(HeatmapDay {
                date,
                sessions: d.sessions.len(),
                turns: d.turns,
                tokens: d.tokens,
                thrash_count: d.thrash_count,
                level,
            });
        } else {
            heatmap.push(HeatmapDay {
                date,
                sessions: 0,
                turns: 0,
                tokens: 0,
                thrash_count: 0,
                level: 0,
            });
        }
    }

    let total_sessions: usize = by_agent.iter().map(|a| a.sessions).sum();
    let total_turns: usize = by_agent.iter().map(|a| a.turns).sum();
    let exact_tokens: u64 = by_agent.iter().map(|a| a.exact_tokens).sum();
    let estimated_tokens: u64 = by_agent.iter().map(|a| a.estimated_tokens).sum();
    let total_tokens = exact_tokens.saturating_add(estimated_tokens);
    let active_minutes: u64 = by_agent.iter().map(|a| a.active_minutes).sum();
    let thrash_count = thrash_alerts.len();

    LedgerReport {
        days: window_days,
        total_sessions,
        total_turns,
        exact_tokens,
        estimated_tokens,
        total_tokens,
        has_estimated: estimated_tokens > 0,
        active_minutes,
        thrash_count,
        by_agent,
        by_repo,
        thrash_alerts,
        heatmap,
    }
}

#[derive(Default)]
struct AgentAcc {
    sessions: usize,
    turns: usize,
    exact_tokens: u64,
    estimated_tokens: u64,
    active_minutes: u64,
    thrash_count: usize,
}

#[derive(Default)]
struct RepoAcc {
    sessions: usize,
    turns: usize,
    total_tokens: u64,
    thrash_count: usize,
}

#[derive(Default)]
struct DayAcc {
    sessions: BTreeSet<String>,
    turns: usize,
    tokens: u64,
    thrash_count: usize,
}

fn collect_agent_logs(
    home: &Path,
    appdata: Option<&Path>,
    localappdata: Option<&Path>,
    extra_roots: &[PathBuf],
    out: &mut Vec<(String, PathBuf)>,
) {
    // 1. Claude Code: ~/.claude/projects/**/*.jsonl
    collect_files_recursive(
        &home.join(".claude").join("projects"),
        0,
        6,
        &["jsonl"],
        None,
        "Claude Code",
        out,
    );

    // 2. Codex: ~/.codex/sessions/**/*.jsonl
    collect_files_recursive(
        &home.join(".codex").join("sessions"),
        0,
        6,
        &["jsonl"],
        None,
        "Codex",
        out,
    );

    // 3. Antigravity: ~/.gemini/antigravity*/brain/**/.system_generated/logs/transcript.jsonl
    let gemini_dir = home.join(".gemini");
    if let Ok(entries) = fs::read_dir(&gemini_dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_dir()
                && !is_reparse_or_symlink(&p)
                && p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with("antigravity"))
            {
                collect_files_recursive(
                    &p.join("brain"),
                    0,
                    6,
                    &["jsonl"],
                    Some("transcript.jsonl"),
                    "Antigravity",
                    out,
                );
            }
        }
    }

    // 4. OpenCode: %LOCALAPPDATA%\opencode\, ~/.local/share/opencode/
    if let Some(local) = localappdata {
        collect_files_recursive(
            &local.join("opencode"),
            0,
            5,
            &["jsonl", "json"],
            None,
            "OpenCode",
            out,
        );
    }
    collect_files_recursive(
        &home.join(".local").join("share").join("opencode"),
        0,
        5,
        &["jsonl", "json"],
        None,
        "OpenCode",
        out,
    );

    // 5. Devin: ~/.devin/sessions/, %APPDATA%\Devin\sessions\
    collect_files_recursive(
        &home.join(".devin").join("sessions"),
        0,
        5,
        &["jsonl", "json"],
        None,
        "Devin",
        out,
    );
    if let Some(app) = appdata {
        collect_files_recursive(
            &app.join("Devin").join("sessions"),
            0,
            5,
            &["jsonl", "json"],
            None,
            "Devin",
            out,
        );
        // 6. Cursor / Cline / Roo Code
        collect_files_recursive(
            &app.join("Cursor")
                .join("User")
                .join("globalStorage")
                .join("history"),
            0,
            4,
            &["json", "jsonl"],
            None,
            "Cursor",
            out,
        );
        collect_files_recursive(
            &app.join("Code")
                .join("User")
                .join("globalStorage")
                .join("saoudrizwan.claude-dev")
                .join("tasks"),
            0,
            4,
            &["json", "jsonl"],
            None,
            "Cline",
            out,
        );
        collect_files_recursive(
            &app.join("Code")
                .join("User")
                .join("globalStorage")
                .join("rooveterinaryinc.roo-cline")
                .join("tasks"),
            0,
            4,
            &["json", "jsonl"],
            None,
            "Roo Code",
            out,
        );
    }

    // 7. OpenBot: ~/OpenBot/Shared/tmp
    collect_files_recursive(
        &home.join("OpenBot").join("Shared").join("tmp"),
        0,
        4,
        &["jsonl", "json"],
        None,
        "OpenBot",
        out,
    );

    // 8. Custom fixture roots (--roots)
    for root in extra_roots {
        collect_extra_root(root, 0, 6, out);
    }
}

fn collect_extra_root(dir: &Path, depth: usize, max_depth: usize, out: &mut Vec<(String, PathBuf)>) {
    if depth > max_depth || !dir.is_dir() || is_reparse_or_symlink(dir) {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut paths: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
    paths.sort();
    for path in paths {
        if is_reparse_or_symlink(&path) || is_forbidden_path(&path) {
            continue;
        }
        if path.is_dir() {
            collect_extra_root(&path, depth + 1, max_depth, out);
        } else if path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("jsonl") || e.eq_ignore_ascii_case("json"))
        {
            let agent = infer_agent_from_path(&path);
            out.push((agent, path));
        }
    }
}

fn collect_files_recursive(
    dir: &Path,
    depth: usize,
    max_depth: usize,
    exts: &[&str],
    exact_name: Option<&str>,
    agent: &str,
    out: &mut Vec<(String, PathBuf)>,
) {
    if depth > max_depth || !dir.is_dir() || is_reparse_or_symlink(dir) {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut paths: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
    paths.sort();
    for path in paths {
        if is_reparse_or_symlink(&path) || is_forbidden_path(&path) {
            continue;
        }
        if path.is_dir() {
            collect_files_recursive(&path, depth + 1, max_depth, exts, exact_name, agent, out);
            continue;
        }
        if let Some(req) = exact_name {
            if path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.eq_ignore_ascii_case(req))
            {
                out.push((agent.to_owned(), path));
            }
            continue;
        }
        let ext_ok = path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| exts.iter().any(|x| e.eq_ignore_ascii_case(x)));
        if ext_ok {
            out.push((agent.to_owned(), path));
        }
    }
}

fn normalize_agent_name(raw: &str) -> String {
    match raw.trim().to_ascii_lowercase().as_str() {
        "claude" | "claude-code" | "claude code" => "Claude Code".into(),
        "codex" => "Codex".into(),
        "cursor" => "Cursor".into(),
        "antigravity" | "agy" => "Antigravity".into(),
        "opencode" | "open-code" => "OpenCode".into(),
        "devin" => "Devin".into(),
        "windsurf" => "Windsurf".into(),
        "cline" => "Cline".into(),
        "roo" | "roo-code" | "roo code" => "Roo Code".into(),
        "aider" | "continue" | "aider-continue" => "Aider / Continue".into(),
        "openbot" => "OpenBot".into(),
        other if !other.is_empty() => raw.trim().to_owned(),
        _ => "Unknown".into(),
    }
}

fn infer_agent_from_path(path: &Path) -> String {
    let lower = path.to_string_lossy().to_ascii_lowercase();
    if lower.contains("claude") && !lower.contains("claude-dev") {
        "Claude Code".into()
    } else if lower.contains("codex") {
        "Codex".into()
    } else if lower.contains("antigravity") || lower.contains("transcript.jsonl") {
        "Antigravity".into()
    } else if lower.contains("opencode") {
        "OpenCode".into()
    } else if lower.contains("devin") {
        "Devin".into()
    } else if lower.contains("cursor") {
        "Cursor".into()
    } else if lower.contains("claude-dev") || lower.contains("cline") {
        "Cline".into()
    } else if lower.contains("roo-cline") || lower.contains("roo") {
        "Roo Code".into()
    } else if lower.contains("windsurf") {
        "Windsurf".into()
    } else if lower.contains("openbot") {
        "OpenBot".into()
    } else {
        "Custom".into()
    }
}

fn parse_records(text: &str) -> Vec<(Value, usize)> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    // Try single JSON document (array of objects or single object with events/messages)
    if (trimmed.starts_with('[') || trimmed.starts_with('{')) && !trimmed.contains('\n') {
        if let Ok(val) = serde_json::from_str::<Value>(trimmed) {
            return expand_json_value(val, trimmed.len());
        }
    }
    // JSONL line-by-line
    let mut records = Vec::new();
    for line in text.lines() {
        let l = line.trim();
        if l.is_empty() {
            continue;
        }
        if let Ok(val) = serde_json::from_str::<Value>(l) {
            records.push((val, l.len()));
        }
    }
    if !records.is_empty() {
        return records;
    }
    // Multi-line pretty JSON fallback
    if let Ok(val) = serde_json::from_str::<Value>(trimmed) {
        return expand_json_value(val, trimmed.len());
    }
    Vec::new()
}

fn expand_json_value(val: Value, total_bytes: usize) -> Vec<(Value, usize)> {
    match val {
        Value::Array(arr) => {
            let per = total_bytes / arr.len().max(1);
            arr.into_iter().map(|v| (v, per.max(1))).collect()
        }
        Value::Object(ref map) => {
            for key in ["events", "messages", "turns", "entries"] {
                if let Some(Value::Array(arr)) = map.get(key) {
                    let per = total_bytes / arr.len().max(1);
                    return arr.iter().cloned().map(|v| (v, per.max(1))).collect();
                }
            }
            vec![(val, total_bytes.max(1))]
        }
        _ => Vec::new(),
    }
}

fn extract_tokens(val: &Value, byte_len: usize) -> (u64, u64) {
    let usage_sources = [
        val.get("usage").and_then(Value::as_object),
        val.get("message")
            .and_then(Value::as_object)
            .and_then(|m| m.get("usage"))
            .and_then(Value::as_object),
        val.as_object(),
    ];

    for source in usage_sources.into_iter().flatten() {
        let input = source
            .get("input_tokens")
            .or_else(|| source.get("prompt_tokens"))
            .and_then(Value::as_u64);
        let output = source
            .get("output_tokens")
            .or_else(|| source.get("completion_tokens"))
            .and_then(Value::as_u64);
        let total = source.get("total_tokens").and_then(Value::as_u64);

        if input.is_some() || output.is_some() {
            let sum = input.unwrap_or(0).saturating_add(output.unwrap_or(0));
            return (sum.max(total.unwrap_or(0)), 0);
        }
        if let Some(t) = total {
            return (t, 0);
        }
    }

    let est = ((byte_len as u64) / 4).max(1);
    (0, est)
}

fn extract_timestamp(val: &Value) -> Option<i64> {
    for key in ["timestamp", "ts", "time", "created_at", "createdAt", "date"] {
        let Some(v) = val.get(key) else {
            continue;
        };
        if let Some(n) = v.as_i64() {
            // Convert milliseconds to seconds if > 10^11
            return Some(if n > 100_000_000_000 { n / 1000 } else { n });
        }
        if let Some(s) = v.as_str() {
            if let Ok(n) = s.trim().parse::<i64>() {
                return Some(if n > 100_000_000_000 { n / 1000 } else { n });
            }
            if let Some(parsed) = parse_iso_epoch_secs(s) {
                return Some(parsed);
            }
        }
    }
    None
}

fn extract_tool_outcome(val: &Value) -> Option<(String, bool)> {
    let tool = val
        .get("tool")
        .or_else(|| val.get("tool_name"))
        .or_else(|| val.get("toolName"))
        .or_else(|| val.get("command_name"))
        .or_else(|| val.get("name"))
        .and_then(Value::as_str)?;
    let clean_tool = sanitize_basename(tool);
    if clean_tool.is_empty() {
        return None;
    }
    let exit_nonzero = val
        .get("exit_code")
        .or_else(|| val.get("exitCode"))
        .and_then(Value::as_i64)
        .is_some_and(|c| c != 0);
    let is_err_bool = val
        .get("is_error")
        .or_else(|| val.get("isError"))
        .and_then(Value::as_bool)
        == Some(true);
    let status_failed = val
        .get("status")
        .and_then(Value::as_str)
        .is_some_and(|s| s.eq_ignore_ascii_case("error") || s.eq_ignore_ascii_case("failed"));
    let ok_false = val.get("ok").and_then(Value::as_bool) == Some(false);

    Some((clean_tool, exit_nonzero || is_err_bool || status_failed || ok_false))
}

fn extract_edited_file_basename(val: &Value) -> Option<String> {
    let tool = val
        .get("tool")
        .or_else(|| val.get("tool_name"))
        .or_else(|| val.get("toolName"))
        .or_else(|| val.get("action"))
        .or_else(|| val.get("name"))
        .and_then(Value::as_str)?;
    let tl = tool.to_ascii_lowercase();
    let is_edit_tool = matches!(
        tl.as_str(),
        "write_file"
            | "edit_file"
            | "edit"
            | "write"
            | "apply_patch"
            | "multi_edit"
            | "multiedit"
            | "replace_file_content"
            | "multi_replace_file_content"
            | "write_to_file"
            | "str_replace"
    );
    if !is_edit_tool {
        return None;
    }
    let raw_path = val
        .get("file_path")
        .or_else(|| val.get("filePath"))
        .or_else(|| val.get("path"))
        .or_else(|| val.get("target_file"))
        .or_else(|| val.get("targetFile"))
        .or_else(|| {
            val.get("input")
                .and_then(Value::as_object)
                .and_then(|i| {
                    i.get("file_path")
                        .or_else(|| i.get("path"))
                        .or_else(|| i.get("Path"))
                        .or_else(|| i.get("TargetFile"))
                })
        })
        .and_then(Value::as_str)?;
    let base = sanitize_basename(raw_path);
    if base.is_empty() {
        None
    } else {
        Some(base)
    }
}

fn extract_repo_name(val: &Value) -> Option<String> {
    for key in ["repo", "repository", "project", "cwd", "workspace"] {
        if let Some(s) = val.get(key).and_then(Value::as_str) {
            let base = sanitize_basename(s);
            if !base.is_empty() {
                return Some(base);
            }
        }
    }
    None
}

fn infer_repo_from_path(path: &Path) -> Option<String> {
    let parent = path.parent()?.file_name()?.to_str()?;
    let lower = parent.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "sessions" | "logs" | "projects" | "tasks" | "tmp" | "history" | "opencode"
    ) {
        return None;
    }
    Some(sanitize_basename(parent))
}

fn sanitize_basename(raw: &str) -> String {
    let trimmed = raw.trim().trim_end_matches(['/', '\\']);
    let last = trimmed.rsplit(['/', '\\']).next().unwrap_or(trimmed);
    last.chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        .take(64)
        .collect()
}

fn sanitize_session_id(path: &Path) -> String {
    let stem = path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("session");
    let clean: String = stem
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
        .take(32)
        .collect();
    if clean.is_empty() {
        "session".into()
    } else {
        clean
    }
}

fn compute_heatmap_level(tokens: u64, turns: usize, max_tokens: u64) -> u8 {
    if turns == 0 && tokens == 0 {
        return 0;
    }
    if max_tokens == 0 {
        return 1;
    }
    let ratio = (tokens as f64) / (max_tokens as f64);
    if ratio >= 0.75 {
        4
    } else if ratio >= 0.45 {
        3
    } else if ratio >= 0.15 {
        2
    } else {
        1
    }
}

fn parse_iso_epoch_secs(input: &str) -> Option<i64> {
    let b = input.as_bytes();
    if b.len() < 19 || b[4] != b'-' || b[7] != b'-' || (b[10] != b'T' && b[10] != b' ') {
        return None;
    }
    let year: i64 = input.get(0..4)?.parse().ok()?;
    let month: u32 = input.get(5..7)?.parse().ok()?;
    let day: u32 = input.get(8..10)?.parse().ok()?;
    let hour: i64 = input.get(11..13)?.parse().ok()?;
    let min: i64 = input.get(14..16)?.parse().ok()?;
    let sec: i64 = input.get(17..19)?.parse().ok()?;
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || hour > 23 || min > 59 || sec > 59 {
        return None;
    }
    let days = days_from_civil(year, month, day);
    Some(days * 86_400 + hour * 3600 + min * 60 + sec)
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

fn format_utc_date(days_since_epoch: i64) -> String {
    let z = days_since_epoch + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if m <= 2 { 1 } else { 0 };
    format!("{year:04}-{m:02}-{d:02}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static COUNTER: AtomicU64 = AtomicU64::new(0);
    // Fixed reference epoch: 2026-06-15T12:00:00Z
    const FIXED_NOW: i64 = 1_781_524_800;

    fn temp_root() -> PathBuf {
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("aegis-ledger-test-{}-{id}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn sums_exact_usage_tokens_without_marking_estimated() {
        let root = temp_root();
        let proj = root.join(".claude").join("projects").join("demo-repo");
        fs::create_dir_all(&proj).unwrap();
        let lines = format!(
            concat!(
                "{{\"timestamp\":{},\"repo\":\"demo-repo\",\"usage\":{{\"input_tokens\":100,\"output_tokens\":50}}}}\n",
                "{{\"timestamp\":{},\"repo\":\"demo-repo\",\"usage\":{{\"input_tokens\":200,\"output_tokens\":150}}}}\n"
            ),
            FIXED_NOW - 120,
            FIXED_NOW - 60
        );
        fs::write(proj.join("sess-1.jsonl"), lines).unwrap();

        let report = analyze_with_roots(&root, None, None, 7, &[], Some(FIXED_NOW));
        assert_eq!(report.total_sessions, 1);
        assert_eq!(report.total_turns, 2);
        assert_eq!(report.exact_tokens, 500);
        assert_eq!(report.estimated_tokens, 0);
        assert_eq!(report.total_tokens, 500);
        assert!(!report.has_estimated);
        assert_eq!(report.by_agent.len(), 1);
        assert_eq!(report.by_agent[0].agent, "Claude Code");
        assert!(!report.by_agent[0].estimated);
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn falls_back_to_byte_estimation_and_sets_estimated_flag() {
        let root = temp_root();
        let dir = root.join(".codex").join("sessions");
        fs::create_dir_all(&dir).unwrap();
        let line = format!(
            "{{\"timestamp\":{},\"repo\":\"alpha\",\"event\":\"turn\",\"payload\":\"abcdefghijklmnopqrstuvwxyz0123456789\"}}\n",
            FIXED_NOW - 30
        );
        fs::write(dir.join("codex-1.jsonl"), line).unwrap();

        let report = analyze_with_roots(&root, None, None, 7, &[], Some(FIXED_NOW));
        assert_eq!(report.exact_tokens, 0);
        assert!(report.estimated_tokens > 0);
        assert!(report.has_estimated);
        assert_eq!(report.by_agent[0].agent, "Codex");
        assert!(report.by_agent[0].estimated);
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn detects_three_consecutive_tool_failures_as_thrash() {
        let root = temp_root();
        let dir = root.join(".codex").join("sessions");
        fs::create_dir_all(&dir).unwrap();
        let lines = format!(
            concat!(
                "{{\"timestamp\":{},\"tool\":\"cargo_test\",\"exit_code\":101}}\n",
                "{{\"timestamp\":{},\"tool\":\"cargo_test\",\"exit_code\":101}}\n",
                "{{\"timestamp\":{},\"tool\":\"cargo_test\",\"exit_code\":101}}\n"
            ),
            FIXED_NOW - 180,
            FIXED_NOW - 120,
            FIXED_NOW - 60
        );
        fs::write(dir.join("fail-loop.jsonl"), lines).unwrap();

        let report = analyze_with_roots(&root, None, None, 7, &[], Some(FIXED_NOW));
        assert_eq!(report.thrash_count, 1);
        assert_eq!(report.thrash_alerts[0].kind, ThrashKind::RepeatedToolFailure);
        assert_eq!(report.thrash_alerts[0].target, "cargo_test");
        assert_eq!(report.thrash_alerts[0].count, 3);
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn two_failures_then_success_does_not_trigger_thrash() {
        let root = temp_root();
        let dir = root.join(".codex").join("sessions");
        fs::create_dir_all(&dir).unwrap();
        let lines = format!(
            concat!(
                "{{\"timestamp\":{},\"tool\":\"pytest\",\"is_error\":true}}\n",
                "{{\"timestamp\":{},\"tool\":\"pytest\",\"is_error\":true}}\n",
                "{{\"timestamp\":{},\"tool\":\"pytest\",\"is_error\":false}}\n",
                "{{\"timestamp\":{},\"tool\":\"pytest\",\"is_error\":true}}\n"
            ),
            FIXED_NOW - 240,
            FIXED_NOW - 180,
            FIXED_NOW - 120,
            FIXED_NOW - 60
        );
        fs::write(dir.join("no-loop.jsonl"), lines).unwrap();

        let report = analyze_with_roots(&root, None, None, 7, &[], Some(FIXED_NOW));
        assert_eq!(report.thrash_count, 0);
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn detects_six_edits_to_same_file_within_five_minutes_as_edit_oscillation() {
        let root = temp_root();
        let dir = root.join(".claude").join("projects").join("web-app");
        fs::create_dir_all(&dir).unwrap();
        let mut lines = String::new();
        for i in 0..6 {
            lines.push_str(&format!(
                "{{\"timestamp\":{},\"tool\":\"edit_file\",\"file_path\":\"src/components/Button.tsx\"}}\n",
                FIXED_NOW - 250 + i * 30
            ));
        }
        fs::write(dir.join("osc.jsonl"), lines).unwrap();

        let report = analyze_with_roots(&root, None, None, 7, &[], Some(FIXED_NOW));
        assert_eq!(report.thrash_count, 1);
        assert_eq!(report.thrash_alerts[0].kind, ThrashKind::EditOscillation);
        assert_eq!(report.thrash_alerts[0].target, "Button.tsx");
        assert_eq!(report.thrash_alerts[0].count, 6);
        assert_eq!(report.thrash_alerts[0].window_secs, 300);
        assert!(!report.thrash_alerts[0].summary.contains("src/components"));
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn spread_out_edits_beyond_five_minutes_do_not_trigger_oscillation() {
        let root = temp_root();
        let dir = root.join(".claude").join("projects").join("web-app");
        fs::create_dir_all(&dir).unwrap();
        let mut lines = String::new();
        for i in 0..6 {
            lines.push_str(&format!(
                "{{\"timestamp\":{},\"tool\":\"write_file\",\"file_path\":\"src/app.rs\"}}\n",
                FIXED_NOW - 3600 + i * 200
            ));
        }
        fs::write(dir.join("spread.jsonl"), lines).unwrap();

        let report = analyze_with_roots(&root, None, None, 7, &[], Some(FIXED_NOW));
        assert_eq!(report.thrash_count, 0);
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn builds_exact_30_day_sorted_heatmap_with_levels() {
        let root = temp_root();
        let dir = root.join(".devin").join("sessions");
        fs::create_dir_all(&dir).unwrap();
        let lines = format!(
            concat!(
                "{{\"timestamp\":{},\"usage\":{{\"total_tokens\":1000}}}}\n",
                "{{\"timestamp\":{},\"usage\":{{\"total_tokens\":4000}}}}\n"
            ),
            FIXED_NOW - 2 * 86_400,
            FIXED_NOW - 60
        );
        fs::write(dir.join("devin-s1.jsonl"), lines).unwrap();

        let report = analyze_with_roots(&root, None, None, 30, &[], Some(FIXED_NOW));
        assert_eq!(report.days, 30);
        assert_eq!(report.heatmap.len(), 30);
        for pair in report.heatmap.windows(2) {
            assert!(pair[0].date < pair[1].date);
        }
        let last = report.heatmap.last().unwrap();
        assert_eq!(last.tokens, 4000);
        assert_eq!(last.level, 4);
        assert_eq!(report.heatmap[27].tokens, 1000);
        assert!(report.heatmap[27].level >= 1 && report.heatmap[27].level <= 3);
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn never_exposes_prompt_body_or_secrets_in_report() {
        let root = temp_root();
        let dir = root.join(".claude").join("projects").join("secret-proj");
        fs::create_dir_all(&dir).unwrap();
        let secret_prompt = "TOP_SECRET_PROMPT_BODY_DO_NOT_LEAK_998877";
        let fake_key = format!("{}{}", concat!("sk-", "proj-"), "SuperSecretKey1234567890");
        let mut lines = String::new();
        for i in 0..3 {
            lines.push_str(&format!(
                "{{\"timestamp\":{},\"tool\":\"bash\",\"exit_code\":1,\"prompt\":\"{secret_prompt}\",\"api_key\":\"{fake_key}\"}}\n",
                FIXED_NOW - 100 + i * 10
            ));
        }
        fs::write(dir.join("s1.jsonl"), lines).unwrap();

        let report = analyze_with_roots(&root, None, None, 7, &[], Some(FIXED_NOW));
        let json = serde_json::to_string(&report).unwrap();
        assert!(!json.contains(secret_prompt));
        assert!(!json.contains(&fake_key));
        assert_eq!(report.thrash_count, 1);
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn hard_denylist_skips_credential_files_in_extra_roots() {
        let root = temp_root();
        let extra = root.join("custom");
        fs::create_dir_all(&extra).unwrap();
        fs::write(
            extra.join("credentials.json"),
            format!("{{\"timestamp\":{},\"usage\":{{\"total_tokens\":99999}}}}", FIXED_NOW),
        )
        .unwrap();
        fs::write(
            extra.join("auth.json"),
            format!("{{\"timestamp\":{},\"usage\":{{\"total_tokens\":88888}}}}", FIXED_NOW),
        )
        .unwrap();

        let report = analyze_with_roots(&root, None, None, 7, &[extra], Some(FIXED_NOW));
        assert_eq!(report.total_sessions, 0);
        assert_eq!(report.total_tokens, 0);
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn discovers_opencode_antigravity_and_cline_logs() {
        let root = temp_root();
        let appdata = root.join("appdata");
        let local = root.join("local");

        // OpenCode
        fs::create_dir_all(local.join("opencode")).unwrap();
        fs::write(
            local.join("opencode").join("oc-1.jsonl"),
            format!("{{\"timestamp\":{},\"usage\":{{\"prompt_tokens\":120,\"completion_tokens\":80}}}}\n", FIXED_NOW - 50),
        )
        .unwrap();

        // Antigravity
        let agy_log = root
            .join(".gemini")
            .join("antigravity-cli")
            .join("brain")
            .join("conv-1")
            .join(".system_generated")
            .join("logs");
        fs::create_dir_all(&agy_log).unwrap();
        fs::write(
            agy_log.join("transcript.jsonl"),
            format!("{{\"timestamp\":{},\"usage\":{{\"total_tokens\":300}}}}\n", FIXED_NOW - 40),
        )
        .unwrap();

        // Cline
        let cline_tasks = appdata
            .join("Code")
            .join("User")
            .join("globalStorage")
            .join("saoudrizwan.claude-dev")
            .join("tasks");
        fs::create_dir_all(&cline_tasks).unwrap();
        fs::write(
            cline_tasks.join("task-1.json"),
            format!("{{\"timestamp\":{},\"usage\":{{\"total_tokens\":250}}}}", FIXED_NOW - 30),
        )
        .unwrap();

        let report = analyze_with_roots(
            &root,
            Some(&appdata),
            Some(&local),
            7,
            &[],
            Some(FIXED_NOW),
        );
        assert_eq!(report.total_sessions, 3);
        assert_eq!(report.exact_tokens, 750);
        let names: BTreeSet<&str> = report.by_agent.iter().map(|a| a.agent.as_str()).collect();
        assert!(names.contains("OpenCode"));
        assert!(names.contains("Antigravity"));
        assert!(names.contains("Cline"));
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn custom_extra_roots_respects_explicit_agent_field() {
        let root = temp_root();
        let extra = root.join("fixtures");
        fs::create_dir_all(&extra).unwrap();
        fs::write(
            extra.join("sample.jsonl"),
            format!("{{\"agent\":\"devin\",\"timestamp\":{},\"repo\":\"payments\",\"usage\":{{\"total_tokens\":420}}}}\n", FIXED_NOW - 10),
        )
        .unwrap();

        let report = analyze_with_roots(&root, None, None, 7, &[extra], Some(FIXED_NOW));
        assert_eq!(report.by_agent.len(), 1);
        assert_eq!(report.by_agent[0].agent, "Devin");
        assert_eq!(report.by_repo[0].repo, "payments");
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn parses_iso8601_and_millisecond_timestamps() {
        let iso = parse_iso_epoch_secs("2026-06-15T12:00:00Z").unwrap();
        assert_eq!(iso, FIXED_NOW);
        let val_ms = serde_json::json!({"timestamp": FIXED_NOW * 1000});
        assert_eq!(extract_timestamp(&val_ms), Some(FIXED_NOW));
    }

    #[test]
    fn ignores_records_older_than_requested_window() {
        let root = temp_root();
        let dir = root.join(".codex").join("sessions");
        fs::create_dir_all(&dir).unwrap();
        let old_ts = FIXED_NOW - 40 * 86_400;
        fs::write(
            dir.join("old.jsonl"),
            format!("{{\"timestamp\":{old_ts},\"usage\":{{\"total_tokens\":5000}}}}\n"),
        )
        .unwrap();

        let report = analyze_with_roots(&root, None, None, 7, &[], Some(FIXED_NOW));
        assert_eq!(report.total_sessions, 0);
        assert_eq!(report.total_tokens, 0);
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn aggregates_nested_claude_message_usage_and_active_minutes() {
        let root = temp_root();
        let dir = root.join(".claude").join("projects").join("core");
        fs::create_dir_all(&dir).unwrap();
        let lines = format!(
            concat!(
                "{{\"timestamp\":{},\"message\":{{\"usage\":{{\"input_tokens\":50,\"output_tokens\":25}}}}}}\n",
                "{{\"timestamp\":{},\"message\":{{\"usage\":{{\"input_tokens\":75,\"output_tokens\":50}}}}}}\n"
            ),
            FIXED_NOW - 600,
            FIXED_NOW - 60
        );
        fs::write(dir.join("nested.jsonl"), lines).unwrap();

        let report = analyze_with_roots(&root, None, None, 7, &[], Some(FIXED_NOW));
        assert_eq!(report.exact_tokens, 200);
        assert_eq!(report.active_minutes, 9);
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn skips_files_exceeding_8mb_cap() {
        let root = temp_root();
        let extra = root.join("huge");
        fs::create_dir_all(&extra).unwrap();
        let big = extra.join("too-big.jsonl");
        let file = fs::File::create(&big).unwrap();
        file.set_len(MAX_LOG_FILE_BYTES + 1024).unwrap();
        assert!(read_bounded_log(&big).is_none());
        let _ = fs::remove_dir_all(root);
    }
}
