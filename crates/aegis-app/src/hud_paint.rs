//! Pure Rust 2x-supersampled renderer for the Obsidian Shield HUD v0.3 drawer (380x516 logical px).

use crate::command_bar::CommandBarState;
use crate::graphics::Dib;
use aegis_audit::{AuditReport, Severity};
use aegis_gc::GcPlan;
use aegis_gitguard::RepoGuardStatus;
use aegis_ledger::LedgerReport;
use aegis_mcp_guard::McpGuardReport;
use tiny_skia::{Color, Paint, PathBuilder, Pixmap, Rect, Transform};
use windows::{
    core::*,
    Win32::{Foundation::*, Graphics::Gdi::*},
};

const SS: f32 = 2.0;

/// Logical width of the Obsidian Shield HUD panel.
pub const HUD_WIDTH: f32 = 380.0;
/// Logical height of the Obsidian Shield HUD panel.
pub const HUD_HEIGHT: f32 = 556.0;
/// Shadow margin around the panel in logical pixels.
pub const HUD_SHADOW: f32 = 16.0;

/// Interactive actions exposed by buttons inside the native Shield HUD drawer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HudAction {
    /// Re-run live audit, repo inspection, and GC dry-run.
    Refresh,
    /// Open `aegis-dock-settings.exe` directly on the Firewall console.
    OpenConsole,
    /// Open Firewall -> Agent Audit console.
    InspectAudit,
    /// Scan monitored Git repositories right now.
    ScanRepos,
    /// Arm any unarmed Git repositories non-destructively.
    ArmMissingRepos,
    /// Refresh Stage 1 GC dry-run preview.
    GcDryRun,
    /// Execute Stage 1 session-safe cache GC (blocked when active sessions exist).
    GcCleanSafe,
}

/// Snapshot of live firewall state rendered into the native HUD drawer.
#[derive(Debug, Clone)]
pub struct HudSnapshot {
    /// Latest 10-agent permission audit.
    pub audit: AuditReport,
    /// Latest MCP server & local skill supply-chain scan.
    pub mcp: McpGuardReport,
    /// Latest Git guard status across watched repositories.
    pub repos: Vec<RepoGuardStatus>,
    /// Latest session-safe cache GC dry-run plan.
    pub gc: GcPlan,
    /// Latest 7-day local Agent Ledger summary.
    pub ledger: LedgerReport,
    /// Number of Rewind snapshots for the primary watched workspace.
    pub rewind_snapshots: usize,
    /// Display name of the workspace summarized in the Rewind & Proxy bar.
    pub rewind_workspace: String,
    /// Optional status feedback line from the most recent HUD button click.
    pub status_line: String,
    /// Number of blocked secret leaks recorded in the last 7 days.
    pub leaks_7d: usize,
}

impl HudSnapshot {
    /// Collect a live read-only snapshot from the local machine.
    pub fn collect(config: &aegis_core::config::DockConfig) -> Self {
        let audit = aegis_audit::audit_default();
        let mcp = aegis_mcp_guard::scan_default(None);
        let repos = config
            .firewall
            .watched_repos
            .iter()
            .map(|p| aegis_gitguard::inspect_repo(p))
            .collect();
        let gc_opts = aegis_gc::GcOptions::default_for_current_user(
            config.firewall.watched_repos.clone(),
            config.firewall.gc_stage2_enabled,
            config.firewall.gc_min_age_minutes,
            config.firewall.gc_use_recycle_bin,
        );
        let gc = aegis_gc::plan_gc(&gc_opts);
        let ledger = aegis_ledger::analyze_default(7, &[]);
        let (rewind_workspace, rewind_snapshots) = config
            .firewall
            .watched_repos
            .first()
            .cloned()
            .or_else(|| std::env::current_dir().ok())
            .map(|ws| {
                let name = ws
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("workspace")
                    .to_owned();
                let store = aegis_rewind::default_store_dir(&ws);
                let count = aegis_rewind::list_snapshots(&ws, &store)
                    .map(|v| v.len())
                    .unwrap_or(0);
                (name, count)
            })
            .unwrap_or_else(|| ("workspace".into(), 0));
        Self {
            audit,
            mcp,
            repos,
            gc,
            ledger,
            rewind_snapshots,
            rewind_workspace,
            status_line: "Local-Only · Zero Telemetry · ESC to close".into(),
            leaks_7d: 0,
        }
    }

    /// Synthetic snapshot used by unit tests and offline demo rendering (zero personal data).
    pub fn synthetic_demo(armed_all: bool, gc_cleaned: bool) -> Self {
        use aegis_audit::AgentSummary;
        use aegis_gc::{ActiveSession, BusyStatus};
        use aegis_gitguard::HookState;
        use aegis_ledger::AgentLedgerSummary;
        use std::path::PathBuf;

        let agents = vec![
            AgentSummary {
                agent: "Claude Code".into(),
                short_name: "Claude".into(),
                detected: true,
                status: Severity::Ok,
                high: 0,
                medium: 0,
                info: 0,
            },
            AgentSummary {
                agent: "Codex".into(),
                short_name: "Codex".into(),
                detected: true,
                status: Severity::Ok,
                high: 0,
                medium: 0,
                info: 0,
            },
            AgentSummary {
                agent: "Cursor".into(),
                short_name: "Cursor".into(),
                detected: true,
                status: Severity::Ok,
                high: 0,
                medium: 0,
                info: 0,
            },
            AgentSummary {
                agent: "agy".into(),
                short_name: "agy".into(),
                detected: true,
                status: if armed_all {
                    Severity::Ok
                } else {
                    Severity::Medium
                },
                high: 0,
                medium: usize::from(!armed_all),
                info: 0,
            },
            AgentSummary {
                agent: "OpenCode".into(),
                short_name: "OpenCode".into(),
                detected: true,
                status: Severity::Ok,
                high: 0,
                medium: 0,
                info: 0,
            },
            AgentSummary {
                agent: "Devin".into(),
                short_name: "Devin".into(),
                detected: false,
                status: Severity::Ok,
                high: 0,
                medium: 0,
                info: 0,
            },
            AgentSummary {
                agent: "Windsurf".into(),
                short_name: "Windsurf".into(),
                detected: false,
                status: Severity::Ok,
                high: 0,
                medium: 0,
                info: 0,
            },
            AgentSummary {
                agent: "Cline".into(),
                short_name: "Cline".into(),
                detected: false,
                status: Severity::Ok,
                high: 0,
                medium: 0,
                info: 0,
            },
            AgentSummary {
                agent: "Roo Code".into(),
                short_name: "Roo".into(),
                detected: false,
                status: Severity::Ok,
                high: 0,
                medium: 0,
                info: 0,
            },
            AgentSummary {
                agent: "Aider / Continue".into(),
                short_name: "Aider".into(),
                detected: false,
                status: Severity::Ok,
                high: 0,
                medium: 0,
                info: 0,
            },
        ];
        let repos = (1..=7)
            .map(|i| {
                let protected = armed_all || i <= 5;
                RepoGuardStatus {
                    path: PathBuf::from(format!("workspace/repo-{i}")),
                    name: format!("repo-{i}"),
                    state: if protected {
                        HookState::ArmedAegis
                    } else {
                        HookState::Unarmed
                    },
                    protected,
                    note: String::new(),
                }
            })
            .collect();
        let stage1 = if gc_cleaned { 0 } else { 310 * 1024 * 1024 };
        let stage2 = 1_140 * 1024 * 1024;
        Self {
            audit: AuditReport {
                findings: vec![],
                agents,
                high_count: 0,
                medium_count: usize::from(!armed_all),
                info_count: 0,
                ok_count: 5,
                recent_guard_blocks_7d: 0,
            },
            mcp: McpGuardReport {
                scanned_mcp_files: 3,
                scanned_skill_files: 4,
                high_count: 0,
                medium_count: usize::from(!armed_all),
                info_count: 0,
                findings: vec![],
            },
            repos,
            gc: GcPlan {
                busy: BusyStatus {
                    is_busy: true,
                    sessions: vec![
                        ActiveSession {
                            source: "process".into(),
                            label: "claude.exe".into(),
                        },
                        ActiveSession {
                            source: "process".into(),
                            label: "agy.exe".into(),
                        },
                    ],
                },
                candidates: vec![],
                stage1_bytes: stage1,
                stage2_bytes: stage2,
                total_bytes: stage1 + stage2,
                protected_skips: 12,
            },
            ledger: LedgerReport {
                days: 7,
                total_sessions: 9,
                total_turns: 142,
                exact_tokens: 84_000,
                estimated_tokens: 18_500,
                total_tokens: 102_500,
                has_estimated: true,
                active_minutes: 185,
                thrash_count: usize::from(!armed_all),
                by_agent: vec![
                    AgentLedgerSummary {
                        agent: "Claude Code".into(),
                        sessions: 5,
                        turns: 88,
                        exact_tokens: 84_000,
                        estimated_tokens: 0,
                        total_tokens: 84_000,
                        estimated: false,
                        active_minutes: 120,
                        thrash_count: 0,
                    },
                    AgentLedgerSummary {
                        agent: "Codex".into(),
                        sessions: 4,
                        turns: 54,
                        exact_tokens: 0,
                        estimated_tokens: 18_500,
                        total_tokens: 18_500,
                        estimated: true,
                        active_minutes: 65,
                        thrash_count: usize::from(!armed_all),
                    },
                ],
                by_repo: vec![],
                thrash_alerts: vec![],
                heatmap: vec![],
            },
            rewind_snapshots: 4,
            rewind_workspace: "repo-1".into(),
            status_line: if gc_cleaned {
                "Stage 1 Cleaned · 310 MB moved to Recycle Bin".into()
            } else {
                "Local-Only · Zero Telemetry · ESC to close".into()
            },
            leaks_7d: 0,
        }
    }
}

/// Interactive button hitbox in window client coordinates (physical pixels).
#[derive(Debug, Clone, Copy)]
pub struct HudButton {
    /// Action triggered when clicked.
    pub action: HudAction,
    /// Bounding rectangle in physical client coordinates.
    pub rect: Rect,
}

/// Computed layout for the native Shield HUD window.
#[derive(Debug, Clone)]
pub struct HudLayout {
    /// Total window width in physical pixels (including shadow margin).
    pub width: i32,
    /// Total window height in physical pixels (including shadow margin).
    pub height: i32,
    /// DPI scale factor.
    pub scale: f32,
    /// Panel rectangle in physical client coordinates.
    pub panel: Rect,
    /// Clickable button hitboxes.
    pub buttons: Vec<HudButton>,
}

impl HudLayout {
    /// Build physical geometry and button hitboxes for the given DPI scale.
    pub fn compute(scale: f32) -> Self {
        let s = scale;
        let pad = HUD_SHADOW * s;
        let pw = HUD_WIDTH * s;
        let ph = HUD_HEIGHT * s;
        let panel = Rect::from_xywh(pad, pad, pw, ph).unwrap();

        let btn = |action: HudAction, x: f32, y: f32, w: f32, h: f32| HudButton {
            action,
            rect: Rect::from_xywh(panel.left() + x * s, panel.top() + y * s, w * s, h * s)
                .unwrap(),
        };

        let buttons = vec![
            btn(HudAction::Refresh, 312.0, 14.0, 24.0, 24.0),
            btn(HudAction::OpenConsole, 340.0, 14.0, 24.0, 24.0),
            btn(HudAction::InspectAudit, 268.0, 166.0, 86.0, 26.0),
            btn(HudAction::ScanRepos, 24.0, 286.0, 158.0, 28.0),
            btn(HudAction::ArmMissingRepos, 194.0, 286.0, 162.0, 28.0),
            btn(HudAction::GcDryRun, 24.0, 402.0, 158.0, 28.0),
            btn(HudAction::GcCleanSafe, 194.0, 402.0, 162.0, 28.0),
        ];

        Self {
            width: (pw + 2.0 * pad).ceil() as i32,
            height: (ph + 2.0 * pad).ceil() as i32,
            scale: s,
            panel,
            buttons,
        }
    }

    /// Hit-test a physical client-space point against HUD buttons.
    pub fn hit(&self, pt: POINT) -> Option<HudAction> {
        let (x, y) = (pt.x as f32, pt.y as f32);
        self.buttons.iter().find_map(|b| {
            (x >= b.rect.left()
                && x < b.rect.right()
                && y >= b.rect.top()
                && y < b.rect.bottom())
            .then_some(b.action)
        })
    }
}

/// Format bytes cleanly as `B`, `KB`, `MB`, or `GB`.
pub fn format_bytes(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    const GB: f64 = MB * 1024.0;
    let b = bytes as f64;
    if b >= GB {
        format!("{:.2} GB", b / GB)
    } else if b >= MB {
        format!("{:.0} MB", b / MB)
    } else if b >= KB {
        format!("{:.0} KB", b / KB)
    } else {
        format!("{bytes} B")
    }
}

/// Format compact token counts (`920`, `48.5K`, `1.2M`).
pub fn format_tokens(tokens: u64) -> String {
    if tokens >= 1_000_000 {
        format!("{:.1}M", tokens as f64 / 1_000_000.0)
    } else if tokens >= 1_000 {
        format!("{:.1}K", tokens as f64 / 1_000.0)
    } else {
        tokens.to_string()
    }
}

/// Format the 1-line 7-day Agent Ledger summary rendered in the HUD drawer.
pub fn format_ledger_bar(ledger: &LedgerReport) -> String {
    let active_agents = ledger.by_agent.len();
    let tok_label = if ledger.has_estimated {
        format!("Est. {} Tokens", format_tokens(ledger.total_tokens))
    } else {
        format!("{} Tokens", format_tokens(ledger.total_tokens))
    };
    format!(
        "Active: {} Agents · {} · Thrash Alerts: {}",
        active_agents, tok_label, ledger.thrash_count
    )
}

/// Format the 1-line Rewind & MCP Proxy summary rendered in the HUD drawer.
pub fn format_rewind_proxy_bar(snapshots: usize, workspace: &str) -> String {
    format!("{snapshots} Snap(s) ({workspace}) · MCP Proxy: stdio")
}

/// Render the Obsidian Shield HUD drawer into a premultiplied RGBA pixmap.
pub unsafe fn render(
    snapshot: &HudSnapshot,
    layout: &HudLayout,
    hovered: Option<HudAction>,
) -> Result<Pixmap> {
    render_with_command_bar(snapshot, layout, hovered, None)
}

/// Render the Obsidian Shield HUD drawer with optional native command bar state.
pub unsafe fn render_with_command_bar(
    snapshot: &HudSnapshot,
    layout: &HudLayout,
    hovered: Option<HudAction>,
    command_bar: Option<&CommandBarState>,
) -> Result<Pixmap> {
    let sw = (layout.width as f32 * SS).round() as u32;
    let sh = (layout.height as f32 * SS).round() as u32;
    let mut pix = Pixmap::new(sw, sh).ok_or_else(|| Error::new(E_OUTOFMEMORY, "hud pixmap"))?;
    let s = layout.scale * SS;
    let p = scale_rect(layout.panel, SS);

    // Subtle soft drop shadow
    draw_shadow(&mut pix, p, s);

    // Outer hairline border + Surface 0 (#0B0D10)
    fill_rounded(&mut pix, p, 12.0 * s, Color::from_rgba8(255, 255, 255, 28));
    let inner = Rect::from_xywh(p.x() + s / SS, p.y() + s / SS, p.width() - 2.0 * s / SS, p.height() - 2.0 * s / SS).unwrap();
    fill_rounded(&mut pix, inner, 11.0 * s, Color::from_rgba8(11, 13, 16, 248));

    let text_primary = [241, 243, 246];
    let text_muted = [139, 148, 163];
    let safe_rgb = [34, 197, 94];
    let warn_rgb = [245, 158, 11];
    let risk_rgb = [239, 68, 68];

    // Header bar
    draw_shield_glyph(&mut pix, p.left() + 16.0 * s, p.top() + 17.0 * s, 18.0 * s);
    draw_text(
        &mut pix,
        "AEGISDOCK FIREWALL",
        12.5,
        rect_rel(p, 40.0, 14.0, 160.0, 24.0, s),
        text_primary,
        s,
        700,
        false,
    )?;

    // Global status pill
    let unarmed = snapshot.repos.iter().filter(|r| !r.protected).count();
    let total_high = snapshot.audit.high_count + snapshot.mcp.high_count;
    let total_warn = snapshot.audit.medium_count + snapshot.mcp.medium_count + unarmed;
    let (pill_label, pill_rgb) = if total_high > 0 {
        (format!("● {} HIGH", total_high), risk_rgb)
    } else if total_warn > 0 {
        (format!("● {} WARN", total_warn), warn_rgb)
    } else {
        ("● PROTECTED".into(), safe_rgb)
    };
    let pill_rect = rect_rel(p, 206.0, 15.0, 96.0, 22.0, s);
    fill_rounded(
        &mut pix,
        pill_rect,
        11.0 * s,
        Color::from_rgba8(pill_rgb[0], pill_rgb[1], pill_rgb[2], 32),
    );
    draw_text(&mut pix, &pill_label, 10.5, pill_rect, pill_rgb, s, 600, true)?;

    // Header icon buttons: Refresh & Settings Console
    draw_button(
        &mut pix,
        rect_rel(p, 312.0, 14.0, 24.0, 24.0, s),
        "↻",
        12.0,
        hovered == Some(HudAction::Refresh),
        s,
    )?;
    draw_button(
        &mut pix,
        rect_rel(p, 340.0, 14.0, 24.0, 24.0, s),
        "⚙",
        12.0,
        hovered == Some(HudAction::OpenConsole),
        s,
    )?;

    draw_divider(&mut pix, p.left() + 14.0 * s, p.top() + 48.0 * s, p.width() - 28.0 * s, s);

    // Native Mini Command Bar (y=54..82)
    let cmd_rect = rect_rel(p, 14.0, 54.0, 352.0, 28.0, s);
    let cmd_active = command_bar.is_some_and(|c| c.active || !c.input.is_empty());
    fill_rounded(
        &mut pix,
        cmd_rect,
        6.0 * s,
        if cmd_active {
            Color::from_rgba8(241, 243, 246, 95)
        } else {
            Color::from_rgba8(255, 255, 255, 24)
        },
    );
    let cmd_inner = Rect::from_xywh(
        cmd_rect.x() + s / SS,
        cmd_rect.y() + s / SS,
        cmd_rect.width() - 2.0 * s / SS,
        cmd_rect.height() - 2.0 * s / SS,
    )
    .unwrap();
    fill_rounded(&mut pix, cmd_inner, 5.0 * s, Color::from_rgba8(15, 18, 23, 255));
    if let Some(bar) = command_bar.filter(|c| c.active || !c.input.is_empty()) {
        let prompt = if bar.input.is_empty() {
            "> Type 1-9 or /audit /mcp /arm /gc /ledger /settings".to_owned()
        } else {
            format!("> {}_", bar.input)
        };
        let prompt_rgb = if bar.input.is_empty() {
            text_muted
        } else {
            text_primary
        };
        draw_text(
            &mut pix,
            &prompt,
            11.0,
            rect_rel(p, 22.0, 58.0, 232.0, 20.0, s),
            prompt_rgb,
            s,
            500,
            false,
        )?;
        if let Some(hint) = bar.suggestion() {
            draw_text(
                &mut pix,
                &format!("Tab → {hint}"),
                10.0,
                rect_rel(p, 256.0, 58.0, 102.0, 20.0, s),
                safe_rgb,
                s,
                600,
                true,
            )?;
        }
    } else {
        draw_text(
            &mut pix,
            "> Ctrl+Shift+A · 1-9 launch · /audit /mcp /arm /gc /ledger",
            10.0,
            rect_rel(p, 22.0, 58.0, 336.0, 20.0, s),
            text_muted,
            s,
            400,
            false,
        )?;
    }

    // Card 1: Agent Permissions (10 Agents)
    let c1 = rect_rel(p, 14.0, 90.0, 352.0, 112.0, s);
    draw_card(&mut pix, c1, s);
    let installed_cnt = snapshot.audit.agents.iter().filter(|a| a.detected).count();
    let total_agents = snapshot.audit.agents.len().max(10);
    draw_text(
        &mut pix,
        "AGENT PERMISSIONS (10 AGENTS)",
        10.0,
        rect_rel(p, 26.0, 98.0, 224.0, 18.0, s),
        text_muted,
        s,
        700,
        false,
    )?;
    draw_text(
        &mut pix,
        &format!("{installed_cnt}/{total_agents} Installed"),
        10.0,
        rect_rel(p, 252.0, 98.0, 102.0, 18.0, s),
        text_muted,
        s,
        600,
        true,
    )?;
    let mut prioritized: Vec<&aegis_audit::AgentSummary> = snapshot.audit.agents.iter().collect();
    prioritized.sort_by_key(|a| (a.high == 0, a.medium == 0, !a.detected));
    for (idx, ag) in prioritized.into_iter().take(4).enumerate() {
        let col = (idx % 2) as f32;
        let row = (idx / 2) as f32;
        let bx = 26.0 + col * 168.0;
        let by = 120.0 + row * 22.0;
        let (st_text, st_rgb) = if ag.high > 0 {
            (format!("{} HIGH", ag.high), risk_rgb)
        } else if ag.medium > 0 {
            (format!("{} MED", ag.medium), warn_rgb)
        } else if ag.detected {
            ("OK".into(), safe_rgb)
        } else {
            ("N/A".into(), text_muted)
        };
        fill_circle(
            &mut pix,
            p.left() + (bx + 4.0) * s,
            p.top() + (by + 9.0) * s,
            3.2 * s,
            Color::from_rgba8(st_rgb[0], st_rgb[1], st_rgb[2], 255),
        );
        draw_text(
            &mut pix,
            &ag.short_name,
            11.5,
            rect_rel(p, bx + 13.0, by, 78.0, 18.0, s),
            text_primary,
            s,
            500,
            false,
        )?;
        draw_text(
            &mut pix,
            &st_text,
            10.5,
            rect_rel(p, bx + 92.0, by, 66.0, 18.0, s),
            st_rgb,
            s,
            600,
            false,
        )?;
    }
    let risk_summary = format!(
        "Risks: {} HIGH · {} MED · {} OK",
        snapshot.audit.high_count, snapshot.audit.medium_count, snapshot.audit.ok_count
    );
    draw_text(
        &mut pix,
        &risk_summary,
        10.5,
        rect_rel(p, 26.0, 170.0, 234.0, 18.0, s),
        if snapshot.audit.high_count > 0 {
            risk_rgb
        } else if snapshot.audit.medium_count > 0 {
            warn_rgb
        } else {
            text_muted
        },
        s,
        500,
        false,
    )?;
    draw_button(
        &mut pix,
        rect_rel(p, 268.0, 166.0, 86.0, 26.0, s),
        "Inspect →",
        11.0,
        hovered == Some(HudAction::InspectAudit),
        s,
    )?;

    // Card 2: Git & MCP Guard
    let c2 = rect_rel(p, 14.0, 210.0, 352.0, 114.0, s);
    draw_card(&mut pix, c2, s);
    draw_text(
        &mut pix,
        "GIT & MCP GUARD",
        10.0,
        rect_rel(p, 26.0, 218.0, 260.0, 18.0, s),
        text_muted,
        s,
        700,
        false,
    )?;
    let armed_cnt = snapshot.repos.iter().filter(|r| r.protected).count();
    let total_repos = snapshot.repos.len();
    let repo_line = if total_repos == 0 {
        "No repos registered yet · Add in Console".into()
    } else {
        format!(
            "{armed_cnt} / {total_repos} Repos Armed  ·  {} Leaks (7d)",
            snapshot.leaks_7d
        )
    };
    let repo_color = if total_repos > 0 && armed_cnt == total_repos {
        safe_rgb
    } else if total_repos > 0 {
        warn_rgb
    } else {
        text_muted
    };
    draw_text(
        &mut pix,
        &repo_line,
        12.0,
        rect_rel(p, 26.0, 239.0, 328.0, 20.0, s),
        repo_color,
        s,
        600,
        false,
    )?;
    let mcp_line = format!(
        "MCP & Skills: {} HIGH · {} MED ({} files scanned)",
        snapshot.mcp.high_count,
        snapshot.mcp.medium_count,
        snapshot.mcp.scanned_mcp_files + snapshot.mcp.scanned_skill_files
    );
    let mcp_color = if snapshot.mcp.high_count > 0 {
        risk_rgb
    } else if snapshot.mcp.medium_count > 0 {
        warn_rgb
    } else {
        safe_rgb
    };
    draw_text(
        &mut pix,
        &mcp_line,
        11.0,
        rect_rel(p, 26.0, 260.0, 328.0, 18.0, s),
        mcp_color,
        s,
        500,
        false,
    )?;
    draw_button(
        &mut pix,
        rect_rel(p, 24.0, 286.0, 158.0, 28.0, s),
        "Scan Now",
        11.5,
        hovered == Some(HudAction::ScanRepos),
        s,
    )?;
    draw_button(
        &mut pix,
        rect_rel(p, 194.0, 286.0, 162.0, 28.0, s),
        "Arm Missing Repos",
        11.5,
        hovered == Some(HudAction::ArmMissingRepos),
        s,
    )?;

    // Card 3: Session-Safe Cache GC
    let c3 = rect_rel(p, 14.0, 332.0, 352.0, 110.0, s);
    draw_card(&mut pix, c3, s);
    draw_text(
        &mut pix,
        "SESSION-SAFE CACHE GC",
        10.0,
        rect_rel(p, 26.0, 340.0, 260.0, 18.0, s),
        text_muted,
        s,
        700,
        false,
    )?;
    let gc_line = format!(
        "Reclaimable: {} (Stage 1: {})",
        format_bytes(snapshot.gc.total_bytes),
        format_bytes(snapshot.gc.stage1_bytes)
    );
    draw_text(
        &mut pix,
        &gc_line,
        11.5,
        rect_rel(p, 26.0, 359.0, 328.0, 18.0, s),
        text_primary,
        s,
        600,
        false,
    )?;
    let (lock_text, lock_rgb) = if snapshot.gc.busy.is_busy {
        (
            format!(
                "[LOCK] {} Active Session(s) Protected",
                snapshot.gc.busy.sessions.len()
            ),
            warn_rgb,
        )
    } else {
        ("Idle · Safe to Clean (Recycle Bin)".into(), safe_rgb)
    };
    draw_text(
        &mut pix,
        &lock_text,
        10.5,
        rect_rel(p, 26.0, 379.0, 328.0, 18.0, s),
        lock_rgb,
        s,
        500,
        false,
    )?;
    draw_button(
        &mut pix,
        rect_rel(p, 24.0, 402.0, 158.0, 28.0, s),
        "Dry-Run Preview",
        11.5,
        hovered == Some(HudAction::GcDryRun),
        s,
    )?;
    draw_button(
        &mut pix,
        rect_rel(p, 194.0, 402.0, 162.0, 28.0, s),
        "Clean Safe Cache",
        11.5,
        hovered == Some(HudAction::GcCleanSafe),
        s,
    )?;

    // Bar 4: AGENT LEDGER (7D) 1-line summary bar
    let c4 = rect_rel(p, 14.0, 450.0, 352.0, 34.0, s);
    draw_card(&mut pix, c4, s);
    draw_text(
        &mut pix,
        "LEDGER 7D",
        9.5,
        rect_rel(p, 24.0, 458.0, 68.0, 18.0, s),
        text_muted,
        s,
        700,
        false,
    )?;
    let ledger_summary = format_ledger_bar(&snapshot.ledger);
    let ledger_rgb = if snapshot.ledger.thrash_count > 0 {
        warn_rgb
    } else {
        text_primary
    };
    draw_text(
        &mut pix,
        &ledger_summary,
        10.5,
        rect_rel(p, 92.0, 458.0, 264.0, 18.0, s),
        ledger_rgb,
        s,
        600,
        false,
    )?;

    // Bar 5: REWIND & PROXY 1-line summary bar
    let c5 = rect_rel(p, 14.0, 490.0, 352.0, 34.0, s);
    draw_card(&mut pix, c5, s);
    draw_text(
        &mut pix,
        "REWIND & PROXY",
        9.0,
        rect_rel(p, 24.0, 498.0, 96.0, 18.0, s),
        text_muted,
        s,
        700,
        false,
    )?;
    let rp_summary = format_rewind_proxy_bar(snapshot.rewind_snapshots, &snapshot.rewind_workspace);
    draw_text(
        &mut pix,
        &rp_summary,
        10.5,
        rect_rel(p, 122.0, 498.0, 234.0, 18.0, s),
        safe_rgb,
        s,
        600,
        false,
    )?;

    // Footer status line
    draw_text(
        &mut pix,
        &snapshot.status_line,
        10.0,
        rect_rel(p, 16.0, 531.0, 348.0, 18.0, s),
        text_muted,
        s,
        400,
        true,
    )?;

    // Downsample 2x supersampled buffer with premultiplied alpha clamping
    let source = image::RgbaImage::from_raw(pix.width(), pix.height(), pix.take()).unwrap();
    let mut data = image::imageops::resize(
        &source,
        layout.width as u32,
        layout.height as u32,
        image::imageops::FilterType::Lanczos3,
    )
    .into_raw();
    for pixel in data.as_chunks_mut::<4>().0 {
        for ch in 0..3 {
            pixel[ch] = pixel[ch].min(pixel[3]);
        }
    }
    Pixmap::from_vec(
        data,
        tiny_skia::IntSize::from_wh(layout.width as u32, layout.height as u32).unwrap(),
    )
    .ok_or_else(|| Error::new(E_FAIL, "hud final pixmap"))
}

fn scale_rect(r: Rect, factor: f32) -> Rect {
    Rect::from_xywh(r.x() * factor, r.y() * factor, r.width() * factor, r.height() * factor).unwrap()
}

fn rect_rel(panel: Rect, x: f32, y: f32, w: f32, h: f32, s: f32) -> Rect {
    Rect::from_xywh(panel.left() + x * s, panel.top() + y * s, w * s, h * s).unwrap()
}

fn fill_rounded(pix: &mut Pixmap, rect: Rect, radius: f32, color: Color) {
    let (x, y, w, h) = (rect.x(), rect.y(), rect.width(), rect.height());
    let r = radius.min(w / 2.0).min(h / 2.0);
    let mut pb = PathBuilder::new();
    pb.move_to(x + r, y);
    pb.line_to(x + w - r, y);
    pb.quad_to(x + w, y, x + w, y + r);
    pb.line_to(x + w, y + h - r);
    pb.quad_to(x + w, y + h, x + w - r, y + h);
    pb.line_to(x + r, y + h);
    pb.quad_to(x, y + h, x, y + h - r);
    pb.line_to(x, y + r);
    pb.quad_to(x, y, x + r, y);
    pb.close();
    let mut paint = Paint::default();
    paint.set_color(color);
    pix.fill_path(
        &pb.finish().unwrap(),
        &paint,
        tiny_skia::FillRule::Winding,
        Transform::identity(),
        None,
    );
}

fn fill_circle(pix: &mut Pixmap, cx: f32, cy: f32, r: f32, color: Color) {
    if let Some(path) = PathBuilder::from_circle(cx, cy, r) {
        let mut paint = Paint::default();
        paint.set_color(color);
        pix.fill_path(
            &path,
            &paint,
            tiny_skia::FillRule::Winding,
            Transform::identity(),
            None,
        );
    }
}

fn draw_card(pix: &mut Pixmap, rect: Rect, s: f32) {
    fill_rounded(pix, rect, 8.0 * s, Color::from_rgba8(255, 255, 255, 22));
    let inner = Rect::from_xywh(
        rect.x() + s / SS,
        rect.y() + s / SS,
        rect.width() - 2.0 * s / SS,
        rect.height() - 2.0 * s / SS,
    )
    .unwrap();
    fill_rounded(pix, inner, 7.0 * s, Color::from_rgba8(19, 22, 27, 252));
}

unsafe fn draw_button(
    pix: &mut Pixmap,
    rect: Rect,
    label: &str,
    size: f32,
    hovered: bool,
    s: f32,
) -> Result<()> {
    fill_rounded(
        pix,
        rect,
        6.0 * s,
        if hovered {
            Color::from_rgba8(255, 255, 255, 52)
        } else {
            Color::from_rgba8(255, 255, 255, 24)
        },
    );
    let inner = Rect::from_xywh(
        rect.x() + s / SS,
        rect.y() + s / SS,
        rect.width() - 2.0 * s / SS,
        rect.height() - 2.0 * s / SS,
    )
    .unwrap();
    fill_rounded(
        pix,
        inner,
        5.0 * s,
        if hovered {
            Color::from_rgba8(38, 45, 56, 255)
        } else {
            Color::from_rgba8(27, 32, 40, 255)
        },
    );
    draw_text(pix, label, size, rect, [241, 243, 246], s, 600, true)
}

fn draw_divider(pix: &mut Pixmap, x: f32, y: f32, w: f32, s: f32) {
    let mut paint = Paint::default();
    paint.set_color(Color::from_rgba8(255, 255, 255, 22));
    pix.fill_rect(
        Rect::from_xywh(x, y, w, (s / SS).max(1.0)).unwrap(),
        &paint,
        Transform::identity(),
        None,
    );
}

fn draw_shield_glyph(pix: &mut Pixmap, x: f32, y: f32, sz: f32) {
    let mut pb = PathBuilder::new();
    pb.move_to(x + sz * 0.5, y);
    pb.line_to(x + sz * 0.92, y + sz * 0.18);
    pb.line_to(x + sz * 0.92, y + sz * 0.54);
    pb.quad_to(x + sz * 0.92, y + sz * 0.86, x + sz * 0.5, y + sz);
    pb.quad_to(x + sz * 0.08, y + sz * 0.86, x + sz * 0.08, y + sz * 0.54);
    pb.line_to(x + sz * 0.08, y + sz * 0.18);
    pb.close();
    let mut paint = Paint::default();
    paint.set_color(Color::from_rgba8(241, 243, 246, 255));
    pix.fill_path(
        &pb.finish().unwrap(),
        &paint,
        tiny_skia::FillRule::Winding,
        Transform::identity(),
        None,
    );
    // Inner safe green dot
    fill_circle(
        pix,
        x + sz * 0.5,
        y + sz * 0.54,
        sz * 0.16,
        Color::from_rgba8(11, 13, 16, 255),
    );
}

fn draw_shadow(pix: &mut Pixmap, rect: Rect, s: f32) {
    let radius = 12.0 * s;
    let blur = 7.0 * s;
    let spread = 15.0 * s;
    let cx = rect.x() + rect.width() / 2.0;
    let cy = rect.y() + rect.height() / 2.0 + 2.0 * s;
    let left = (rect.left() - spread).max(0.0) as u32;
    let top = (rect.top() - spread).max(0.0) as u32;
    let right = (rect.right() + spread).min(pix.width() as f32) as u32;
    let bottom = (rect.bottom() + spread).min(pix.height() as f32) as u32;
    let width = pix.width();
    for y in top..bottom {
        for x in left..right {
            let qx = (x as f32 + 0.5 - cx).abs() - (rect.width() / 2.0 - radius);
            let qy = (y as f32 + 0.5 - cy).abs() - (rect.height() / 2.0 - radius);
            let dist =
                (qx.max(0.0).powi(2) + qy.max(0.0).powi(2)).sqrt() + qx.max(qy).min(0.0) - radius;
            let alpha = (115.0 * (-dist.max(0.0).powi(2) / (2.0 * blur * blur)).exp()).round() as u8;
            let idx = ((y * width + x) * 4) as usize;
            let old = pix.data()[idx + 3] as u16;
            pix.data_mut()[idx + 3] = (alpha as u16 + old * (255 - alpha as u16) / 255).min(255) as u8;
        }
    }
}

#[allow(clippy::too_many_arguments)]
unsafe fn draw_text(
    pix: &mut Pixmap,
    text: &str,
    size: f32,
    rect: Rect,
    color: [u8; 3],
    scale: f32,
    weight: i32,
    center: bool,
) -> Result<()> {
    let w = rect.width().ceil().max(1.0) as i32;
    let h = rect.height().ceil().max(1.0) as i32;
    let mut dib = Dib::new(w, h)?;
    dib.bytes().fill(0);
    let face = crate::shell::wide("Segoe UI Variable Text");
    let font = CreateFontW(
        -(size * scale).round() as i32,
        0,
        0,
        0,
        weight,
        0,
        0,
        0,
        DEFAULT_CHARSET.0 as u32,
        0,
        0,
        ANTIALIASED_QUALITY.0 as u32,
        0,
        PCWSTR(face.as_ptr()),
    );
    if font.is_invalid() {
        return Err(Error::from_win32());
    }
    let old = SelectObject(dib.dc, font);
    SetBkMode(dib.dc, TRANSPARENT);
    SetTextColor(dib.dc, COLORREF(0xffffff));
    let mut wide: Vec<u16> = text.encode_utf16().collect();
    let mut bounds = RECT {
        left: 0,
        top: 0,
        right: w,
        bottom: h,
    };
    DrawTextW(
        dib.dc,
        &mut wide,
        &mut bounds,
        DT_VCENTER
            | DT_SINGLELINE
            | DT_NOPREFIX
            | DT_END_ELLIPSIS
            | if center { DT_CENTER } else { DT_LEFT },
    );
    SelectObject(dib.dc, old);
    let _ = DeleteObject(font);
    let mut glyph = Pixmap::new(w as u32, h as u32)
        .ok_or_else(|| Error::new(E_OUTOFMEMORY, "hud glyph"))?;
    for (src, dst) in dib
        .bytes()
        .as_chunks::<4>()
        .0
        .iter()
        .zip(glyph.data_mut().as_chunks_mut::<4>().0.iter_mut())
    {
        let a = src[0].max(src[1]).max(src[2]);
        dst[0] = (color[0] as u16 * a as u16 / 255) as u8;
        dst[1] = (color[1] as u16 * a as u16 / 255) as u8;
        dst[2] = (color[2] as u16 * a as u16 / 255) as u8;
        dst[3] = a;
    }
    pix.draw_pixmap(
        rect.x().round() as i32,
        rect.y().round() as i32,
        glyph.as_ref(),
        &tiny_skia::PixmapPaint::default(),
        Transform::identity(),
        None,
    );
    Ok(())
}

/// Draw a compact monochrome 2-second blocked-push banner directly onto the dock pixmap (no WebView2).
pub unsafe fn draw_blocked_banner(
    pix: &mut Pixmap,
    rect: Rect,
    message: &str,
    scale: f32,
    opacity: f32,
) {
    let alpha = opacity.clamp(0.0, 1.0);
    if alpha <= 0.01 {
        return;
    }
    let border_a = (44.0 * alpha).round() as u8;
    let fill_a = (242.0 * alpha).round() as u8;
    let dot_a = (255.0 * alpha).round() as u8;
    fill_rounded(pix, rect, 8.0 * scale, Color::from_rgba8(255, 255, 255, border_a));
    if let Some(inner) = Rect::from_xywh(
        rect.x() + 1.0,
        rect.y() + 1.0,
        (rect.width() - 2.0).max(1.0),
        (rect.height() - 2.0).max(1.0),
    ) {
        fill_rounded(pix, inner, 7.0 * scale, Color::from_rgba8(11, 13, 16, fill_a));
    }
    fill_circle(
        pix,
        rect.left() + 14.0 * scale,
        rect.top() + rect.height() / 2.0,
        3.5 * scale,
        Color::from_rgba8(239, 68, 68, dot_a),
    );
    if let Some(text_rect) = Rect::from_xywh(
        rect.left() + 24.0 * scale,
        rect.top(),
        (rect.width() - 32.0 * scale).max(1.0),
        rect.height(),
    ) {
        let _ = draw_text(
            pix,
            message,
            10.5,
            text_rect,
            [241, 243, 246],
            scale,
            600,
            false,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hud_renders_obsidian_shield_drawer_with_valid_hitboxes() {
        let snap = HudSnapshot::synthetic_demo(false, false);
        assert_eq!(snap.audit.agents.len(), 10);
        let layout = HudLayout::compute(1.0);
        assert_eq!(layout.buttons.len(), 7);
        for btn in &layout.buttons {
            let cx = ((btn.rect.left() + btn.rect.right()) / 2.0) as i32;
            let cy = ((btn.rect.top() + btn.rect.bottom()) / 2.0) as i32;
            assert_eq!(layout.hit(POINT { x: cx, y: cy }), Some(btn.action));
        }
        let pix = unsafe { render(&snap, &layout, Some(HudAction::ArmMissingRepos)).unwrap() };
        assert_eq!(pix.width(), layout.width as u32);
        assert_eq!(pix.height(), layout.height as u32);
        assert!(pix.data().iter().any(|&b| b > 0));
    }

    #[test]
    fn hud_renders_active_command_bar_and_seven_day_ledger_summary() {
        let snap = HudSnapshot::synthetic_demo(false, false);
        let summary = format_ledger_bar(&snap.ledger);
        assert!(summary.contains("Active: 2 Agents"));
        assert!(summary.contains("Est. 102.5K Tokens"));
        assert!(summary.contains("Thrash Alerts: 1"));

        let mut bar = CommandBarState::new(true);
        bar.push_char('/');
        bar.push_char('l');
        bar.push_char('e');
        let layout = HudLayout::compute(1.5);
        let pix = unsafe {
            render_with_command_bar(&snap, &layout, None, Some(&bar)).unwrap()
        };
        assert_eq!(pix.width(), layout.width as u32);
        assert_eq!(pix.height(), layout.height as u32);
        assert!(pix.data().iter().any(|&b| b > 0));
    }
}
