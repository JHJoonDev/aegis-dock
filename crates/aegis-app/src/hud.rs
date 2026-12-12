//! Native Win32 LayeredWindow drawer for the AegisDock Monochrome Shield HUD (no WebView2).

use crate::{
    command_bar::{CommandBarAction, CommandBarState},
    graphics::Surface,
    hud_paint::{HudAction, HudLayout, HudSnapshot},
};
use aegis_core::config::DockConfig;
use std::path::PathBuf;
use windows::{
    core::*,
    Win32::{
        Foundation::*,
        Graphics::Gdi::*,
        System::LibraryLoader::*,
        UI::{HiDpi::*, Input::KeyboardAndMouse::*, WindowsAndMessaging::*},
    },
};

struct HudWindow {
    hwnd: HWND,
    config: DockConfig,
    config_path: PathBuf,
    snapshot: HudSnapshot,
    layout: HudLayout,
    origin: POINT,
    surface: Surface,
    hovered: Option<HudAction>,
    command_bar: CommandBarState,
    launch_item_index: Option<usize>,
    closed: bool,
}

/// Show the interactive native Shield HUD drawer anchored near `at`.
/// Returns `Ok(Some(slot_index))` if the user submitted `1..=9` to launch a dock shortcut.
pub unsafe fn show(
    owner: HWND,
    at: POINT,
    config: DockConfig,
    config_path: PathBuf,
    fallback_scale: f32,
    activate_command_bar: bool,
) -> Result<Option<usize>> {
    let previous = GetForegroundWindow();
    let instance = GetModuleHandleW(None)?;
    let class = w!("AegisDock.ShieldHud.v1");
    let wc = WNDCLASSW {
        lpfnWndProc: Some(wndproc),
        hInstance: instance.into(),
        lpszClassName: class,
        hCursor: LoadCursorW(None, IDC_ARROW)?,
        ..Default::default()
    };
    if RegisterClassW(&wc) == 0 && GetLastError() != ERROR_CLASS_ALREADY_EXISTS {
        return Err(Error::from_win32());
    }

    let (layout, origin) = placement(at, fallback_scale);
    let snapshot = HudSnapshot::collect(&config);
    let mut hud = Box::new(HudWindow {
        hwnd: HWND::default(),
        config,
        config_path,
        snapshot,
        layout,
        origin,
        surface: Surface::default(),
        hovered: None,
        command_bar: CommandBarState::new(activate_command_bar),
        launch_item_index: None,
        closed: false,
    });

    let hwnd = CreateWindowExW(
        WS_EX_LAYERED | WS_EX_TOOLWINDOW | WS_EX_TOPMOST,
        class,
        w!("AegisDock Firewall HUD"),
        WS_POPUP,
        origin.x,
        origin.y,
        hud.layout.width,
        hud.layout.height,
        owner,
        None,
        instance,
        Some((&mut *hud as *mut HudWindow).cast()),
    )?;
    hud.hwnd = hwnd;
    hud.redraw()?;
    let _ = ShowWindow(hwnd, SW_SHOWNORMAL);
    let _ = SetForegroundWindow(hwnd);
    let _ = SetFocus(hwnd);

    let mut msg = MSG::default();
    loop {
        if hud.closed {
            break;
        }
        let status = GetMessageW(&mut msg, None, 0, 0).0;
        if status == -1 {
            return Err(Error::from_win32());
        }
        if status == 0 {
            PostQuitMessage(msg.wParam.0 as i32);
            break;
        }
        let _ = TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }

    let launch = hud.launch_item_index;
    if IsWindow(hwnd).as_bool() {
        let _ = DestroyWindow(hwnd);
    }
    if launch.is_none()
        && !previous.is_invalid()
        && previous != owner
        && IsWindow(previous).as_bool()
    {
        let _ = SetForegroundWindow(previous);
    }
    Ok(launch)
}

unsafe fn placement(at: POINT, fallback_scale: f32) -> (HudLayout, POINT) {
    let monitor = MonitorFromPoint(at, MONITOR_DEFAULTTONEAREST);
    let mut info = MONITORINFO {
        cbSize: std::mem::size_of::<MONITORINFO>() as u32,
        ..Default::default()
    };
    let _ = GetMonitorInfoW(monitor, &mut info);
    let (mut dx, mut dy) = ((96.0 * fallback_scale) as u32, (96.0 * fallback_scale) as u32);
    let _ = GetDpiForMonitor(monitor, MDT_EFFECTIVE_DPI, &mut dx, &mut dy);
    let scale = (dx as f32 / 96.0).max(1.0);
    let layout = HudLayout::compute(scale);
    let work = info.rcWork;
    let x = (at.x - layout.width / 2).clamp(work.left, (work.right - layout.width).max(work.left));
    let y = (at.y - layout.height).clamp(work.top, (work.bottom - layout.height).max(work.top));
    (layout, POINT { x, y })
}

impl HudWindow {
    unsafe fn redraw(&mut self) -> Result<()> {
        let pix = crate::hud_paint::render_with_command_bar(
            &self.snapshot,
            &self.layout,
            self.hovered,
            Some(&self.command_bar),
        )?;
        self.surface.present(self.hwnd, &pix, self.origin)
    }

    unsafe fn finish(&mut self) {
        if self.closed {
            return;
        }
        self.closed = true;
        let _ = DestroyWindow(self.hwnd);
    }

    unsafe fn execute_command(&mut self, cmd: CommandBarAction) {
        match cmd {
            CommandBarAction::LaunchDockItem(idx) => {
                self.launch_item_index = Some(idx);
                self.finish();
            }
            CommandBarAction::Audit => {
                self.snapshot.audit = aegis_audit::audit_default();
                self.snapshot.status_line = format!(
                    "Audit refreshed: {} HIGH · {} MED · {} OK",
                    self.snapshot.audit.high_count,
                    self.snapshot.audit.medium_count,
                    self.snapshot.audit.ok_count
                );
                let _ = self.redraw();
            }
            CommandBarAction::Mcp => {
                self.snapshot.mcp = aegis_mcp_guard::scan_default(None);
                self.snapshot.status_line = format!(
                    "MCP Guard: {} HIGH · {} MED ({} files)",
                    self.snapshot.mcp.high_count,
                    self.snapshot.mcp.medium_count,
                    self.snapshot.mcp.scanned_mcp_files + self.snapshot.mcp.scanned_skill_files
                );
                let _ = self.redraw();
            }
            CommandBarAction::Arm => {
                self.trigger(HudAction::ArmMissingRepos);
            }
            CommandBarAction::Gc => {
                self.trigger(HudAction::GcCleanSafe);
            }
            CommandBarAction::Ledger => {
                self.snapshot.ledger = aegis_ledger::analyze_default(7, &[]);
                self.snapshot.status_line =
                    format!("Ledger 7d: {}", crate::hud_paint::format_ledger_bar(&self.snapshot.ledger));
                let _ = self.redraw();
            }
            CommandBarAction::Rewind => {
                let target_ws = self
                    .config
                    .firewall
                    .watched_repos
                    .first()
                    .cloned()
                    .or_else(|| std::env::current_dir().ok());
                if let Some(ws) = target_ws {
                    let store = aegis_rewind::default_store_dir(&ws);
                    match aegis_rewind::save_snapshot(&ws, &store, "hud-quick-save") {
                        Ok(summary) => {
                            let count = aegis_rewind::list_snapshots(&ws, &store)
                                .map(|v| v.len())
                                .unwrap_or(self.snapshot.rewind_snapshots + 1);
                            self.snapshot.rewind_snapshots = count;
                            self.snapshot.status_line = format!(
                                "Rewind saved: {} ({} files)",
                                summary.id, summary.file_count
                            );
                        }
                        Err(err) => {
                            self.snapshot.status_line = format!("Rewind error: {err}");
                        }
                    }
                } else {
                    self.snapshot.status_line = "Rewind: no workspace configured".into();
                }
                let _ = self.redraw();
            }
            CommandBarAction::Proxy => {
                self.trigger(HudAction::OpenConsole);
            }
            CommandBarAction::Settings => {
                self.trigger(HudAction::OpenConsole);
            }
            CommandBarAction::Snap => {
                let target_ws = self
                    .config
                    .firewall
                    .watched_repos
                    .first()
                    .cloned()
                    .or_else(|| std::env::current_dir().ok());
                if let Some(ws) = target_ws {
                    match aegis_timemachine::create_snapshot(&ws, None, "hud-quick-snap", None) {
                        Ok(snap) => {
                            self.snapshot.status_line = format!(
                                "TimeMachine saved: {} ({} files)",
                                snap.id, snap.file_count
                            );
                        }
                        Err(err) => {
                            self.snapshot.status_line = format!("TimeMachine error: {err}");
                        }
                    }
                } else {
                    self.snapshot.status_line = "TimeMachine: no workspace configured".into();
                }
                let _ = self.redraw();
            }
            CommandBarAction::Rollback => {
                self.trigger(HudAction::OpenConsole);
            }
        }
    }

    unsafe fn trigger(&mut self, action: HudAction) {
        match action {
            HudAction::Refresh => {
                self.snapshot = HudSnapshot::collect(&self.config);
                self.snapshot.status_line = "Refreshed · Local-Only · Zero Telemetry".into();
            }
            HudAction::OpenConsole | HudAction::InspectAudit => {
                aegis_app::settings::open_for_config(&self.config_path);
                self.finish();
                return;
            }
            HudAction::ScanRepos => {
                self.snapshot.repos = self
                    .config
                    .firewall
                    .watched_repos
                    .iter()
                    .map(|p| aegis_gitguard::inspect_repo(p))
                    .collect();
                let armed = self.snapshot.repos.iter().filter(|r| r.protected).count();
                self.snapshot.status_line =
                    format!("Scanned {} repo(s) · {armed} armed", self.snapshot.repos.len());
            }
            HudAction::ArmMissingRepos => {
                let exe = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("aegis-dock.exe"));
                let mut armed_now = 0usize;
                for repo in &self.config.firewall.watched_repos {
                    if let Ok(res) = aegis_gitguard::arm_repo(repo, &exe, false) {
                        if res.changed {
                            armed_now += 1;
                        }
                    }
                }
                self.snapshot.repos = self
                    .config
                    .firewall
                    .watched_repos
                    .iter()
                    .map(|p| aegis_gitguard::inspect_repo(p))
                    .collect();
                self.snapshot.status_line = if armed_now > 0 {
                    format!("Armed {armed_now} missing repo(s) cleanly")
                } else {
                    "All watched repos already armed (or none added)".into()
                };
            }
            HudAction::GcDryRun => {
                let opts = aegis_gc::GcOptions::default_for_current_user(
                    self.config.firewall.watched_repos.clone(),
                    self.config.firewall.gc_stage2_enabled,
                    self.config.firewall.gc_min_age_minutes,
                    self.config.firewall.gc_use_recycle_bin,
                );
                self.snapshot.gc = aegis_gc::plan_gc(&opts);
                self.snapshot.status_line = format!(
                    "Dry-Run: {} candidate(s) · {} reclaimable",
                    self.snapshot.gc.candidates.len(),
                    crate::hud_paint::format_bytes(self.snapshot.gc.total_bytes)
                );
            }
            HudAction::GcCleanSafe => {
                let opts = aegis_gc::GcOptions::default_for_current_user(
                    self.config.firewall.watched_repos.clone(),
                    false,
                    self.config.firewall.gc_min_age_minutes,
                    self.config.firewall.gc_use_recycle_bin,
                );
                let res = aegis_gc::apply_gc(&opts);
                self.snapshot.gc = aegis_gc::plan_gc(&opts);
                self.snapshot.status_line = if res.status == "skipped_busy" {
                    "Blocked: Active AI coding session protected".into()
                } else if res.reclaimed_items > 0 {
                    format!(
                        "Cleaned {} item(s) · {} moved to Recycle Bin",
                        res.reclaimed_items,
                        crate::hud_paint::format_bytes(res.reclaimed_bytes)
                    )
                } else {
                    "No eligible Stage 1 cache items to clean".into()
                };
            }
        }
        let _ = self.redraw();
    }
}

impl Drop for HudWindow {
    fn drop(&mut self) {
        unsafe {
            if !self.hwnd.0.is_null() && IsWindow(self.hwnd).as_bool() {
                SetWindowLongPtrW(self.hwnd, GWLP_USERDATA, 0);
                let _ = DestroyWindow(self.hwnd);
            }
        }
    }
}

unsafe extern "system" fn wndproc(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    if msg == WM_NCCREATE {
        let create = &*(lp.0 as *const CREATESTRUCTW);
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, create.lpCreateParams as isize);
        return DefWindowProcW(hwnd, msg, wp, lp);
    }
    let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut HudWindow;
    if ptr.is_null() {
        return DefWindowProcW(hwnd, msg, wp, lp);
    }
    let hud = &mut *ptr;
    match msg {
        WM_MOUSEMOVE => {
            let pt = POINT {
                x: lp.0 as i16 as i32,
                y: (lp.0 >> 16) as i16 as i32,
            };
            let hit = hud.layout.hit(pt);
            if hit != hud.hovered {
                hud.hovered = hit;
                let _ = hud.redraw();
            }
            LRESULT(0)
        }
        WM_LBUTTONUP => {
            let pt = POINT {
                x: lp.0 as i16 as i32,
                y: (lp.0 >> 16) as i16 as i32,
            };
            if let Some(action) = hud.layout.hit(pt) {
                hud.trigger(action);
            }
            LRESULT(0)
        }
        WM_KEYDOWN => {
            let vk = wp.0 as u16;
            if vk == VK_ESCAPE.0 {
                if hud.command_bar.handle_escape() {
                    hud.finish();
                } else {
                    let _ = hud.redraw();
                }
            } else if vk == VK_TAB.0 {
                if hud.command_bar.apply_autocomplete() {
                    let _ = hud.redraw();
                }
            } else if vk == VK_BACK.0 {
                if hud.command_bar.backspace() {
                    let _ = hud.redraw();
                }
            } else if vk == VK_RETURN.0 {
                if let Some(cmd) = hud.command_bar.submit() {
                    hud.execute_command(cmd);
                } else if !hud.command_bar.input.is_empty() {
                    hud.snapshot.status_line =
                        format!("Unknown command: {}", hud.command_bar.input);
                    let _ = hud.redraw();
                }
            }
            LRESULT(0)
        }
        WM_CHAR => {
            if let Some(ch) = char::from_u32(wp.0 as u32) {
                if hud.command_bar.push_char(ch) {
                    let _ = hud.redraw();
                }
            }
            LRESULT(0)
        }
        WM_ACTIVATE => {
            if (wp.0 & 0xffff) == WA_INACTIVE as usize {
                hud.finish();
            }
            LRESULT(0)
        }
        WM_CLOSE => {
            hud.finish();
            LRESULT(0)
        }
        WM_DESTROY => {
            hud.closed = true;
            LRESULT(0)
        }
        WM_NCDESTROY => {
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
            hud.hwnd = HWND::default();
            hud.closed = true;
            DefWindowProcW(hwnd, msg, wp, lp)
        }
        _ => DefWindowProcW(hwnd, msg, wp, lp),
    }
}
