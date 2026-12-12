#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod actions;
mod app;
mod appbar;
mod cli;
mod command_bar;
mod desktop;
mod drag;
mod fidelity;
mod graphics;
mod hud;
mod hud_paint;
mod indicator;
mod input;
mod menu;
mod motion;
mod persistence;
mod popup;
mod popup_paint;
mod quantized;
mod shell;
mod skin;
mod startup;
mod text;
mod tray;
mod undo;
mod window_preview;

use app::App;
use aegis_core::config::DockConfig;
use std::{path::PathBuf, time::Instant};
use windows::{
    core::*,
    Win32::{
        Foundation::*,
        System::{Com::*, LibraryLoader::*, Threading::*},
        UI::{HiDpi::*, Shell::*, WindowsAndMessaging::*},
    },
};

const WM_MOUSELEAVE: u32 = 0x02a3;
const HUD_HOTKEY_ID: i32 = 2;

fn main() {
    let raw_args: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
    if let Some(code) = cli::try_run(&raw_args) {
        std::process::exit(code);
    }
    if let Err(error) = unsafe { run() } {
        eprintln!("AegisDock: {error}");
        std::process::exit(1);
    }
}

unsafe fn run() -> std::result::Result<(), Box<dyn std::error::Error>> {
    let mut path = DockConfig::default_path();
    let mut smoke = false;
    let mut capture = None;
    let mut capture_hud: Option<PathBuf> = None;
    let mut capture_hud_state = String::from("live");
    let mut hover_at = None;
    let mut running_ids = None;
    let mut args = std::env::args_os().skip(1);
    while let Some(arg) = args.next() {
        if arg == "--config" {
            path = PathBuf::from(args.next().ok_or("--config needs a path")?);
        } else if arg == "--smoke" {
            smoke = true;
        } else if arg == "--capture" {
            capture = Some(PathBuf::from(
                args.next().ok_or("--capture needs an output PNG path")?,
            ));
        } else if arg == "--capture-hud" {
            capture_hud = Some(PathBuf::from(
                args.next().ok_or("--capture-hud needs an output PNG path")?,
            ));
        } else if arg == "--capture-hud-state" {
            capture_hud_state = args
                .next()
                .ok_or("--capture-hud-state needs warn|armed|cleaned|live")?
                .to_string_lossy()
                .into_owned();
        } else if arg == "--running-ids" {
            let value = args
                .next()
                .ok_or("--running-ids needs comma-separated item IDs or none")?
                .to_string_lossy()
                .into_owned();
            let mut ids = std::collections::HashSet::new();
            if !value.eq_ignore_ascii_case("none") {
                for item in value.split(',') {
                    let id = item.trim().parse::<u64>()?;
                    if id == 0 {
                        return Err("running item IDs must be positive".into());
                    }
                    ids.insert(id);
                }
            }
            running_ids = Some(ids);
        } else if arg == "--hover-at" {
            let value = args
                .next()
                .ok_or("--hover-at needs a dock-local axis coordinate")?
                .to_string_lossy()
                .parse::<f32>()?;
            if !value.is_finite() {
                return Err("--hover-at must be finite".into());
            }
            hover_at = Some(value);
        } else {
            return Err(format!("unknown argument: {}", arg.to_string_lossy()).into());
        }
    }
    if hover_at.is_some() && capture.is_none() {
        return Err("--hover-at requires --capture".into());
    }
    if running_ids.is_some() && capture.is_none() {
        return Err("--running-ids requires --capture".into());
    }
    let _ = SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
    CoInitializeEx(None, COINIT_APARTMENTTHREADED).ok()?;
    if let Some(output) = capture_hud {
        let snapshot = match capture_hud_state.as_str() {
            "warn" => hud_paint::HudSnapshot::synthetic_demo(false, false),
            "armed" => hud_paint::HudSnapshot::synthetic_demo(true, false),
            "cleaned" => hud_paint::HudSnapshot::synthetic_demo(true, true),
            _ => hud_paint::HudSnapshot::collect(&startup::load(&path)?),
        };
        let layout = hud_paint::HudLayout::compute(2.0);
        if let Some(parent) = output.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent)?;
        }
        hud_paint::render(&snapshot, &layout, None)?.save_png(&output)?;
        CoUninitialize();
        return Ok(());
    }
    if let Some(output) = capture {
        let config = startup::load(&path)?;
        let _embedded_fonts = aegis_fonts::register_family_from_current_module(&config.appearance.label.font)
            .map_err(|error| eprintln!("bundled fonts: {error}"))
            .ok();
        let mut state = App::new(config, path);
        let synthetic_running = running_ids.is_some();
        if let Some(ids) = running_ids {
            state.desktop.simulate_running(ids);
        }
        state.seed();
        state.reposition();
        if let Some(axis) = hover_at {
            state.pointer = Some(axis - state.rest_start());
            state.zoom = motion::LinearTween::new(1.0, 1.0, now(state.start), 0);
            let _ = state.render_frame()?;
            state.hovered = state
                .bounds
                .iter()
                .enumerate()
                .find(|(index, rect)| {
                    !matches!(
                        state.config.items[*index].kind,
                        aegis_core::config::ItemKind::Separator
                    ) && axis
                        >= if state.horizontal {
                            rect.left()
                        } else {
                            rect.top()
                        }
                        && axis
                            < if state.horizontal {
                                rect.right()
                            } else {
                                rect.bottom()
                            }
                })
                .map(|(index, _)| index);
        }
        if let Some(parent) = output.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent)?;
        }
        state.render_frame()?.save_png(&output)?;
        let items = state
            .bounds
            .iter()
            .zip(&state.config.items)
            .enumerate()
            .map(|(index, (r, item))| {
                format!(
                    "{{\"id\":{},\"separator\":{},\"rect\":{},\"slot_rect\":{},\"draw_rect\":{},\"draw_rect_logical\":{},\"running\":{},\"indicator_rect\":{}}}",
                    item.id,
                    matches!(item.kind, aegis_core::config::ItemKind::Separator),
                    screen_rect(*r, state.origin),
                    screen_rect(*r, state.origin),
                    screen_rect(
                        state
                            .draw_bounds
                            .get(index)
                            .copied()
                            .flatten()
                            .unwrap_or(*r),
                        state.origin
                    ),
                    scaled_screen_rect(state.draw_bounds.get(index).copied().flatten().unwrap_or(*r),state.origin,state.scale),
                    state.desktop.is_running(item.id),
                    state.indicator_bounds.get(index).copied().flatten().map(|r|screen_rect(r,state.origin)).unwrap_or_else(||"null".into())
                )
            })
            .collect::<Vec<_>>()
            .join(",");
        let panel = state
            .panel_bounds
            .map(|r| screen_rect(r, state.origin))
            .unwrap_or_else(|| "null".into());
        let label = state
            .label_bounds
            .map(|r| screen_rect(r, state.origin))
            .unwrap_or_else(|| "null".into());
        let hover = hover_at
            .map(|v| v.to_string())
            .unwrap_or_else(|| "null".into());
        std::fs::write(output.with_extension("geometry.json"),format!("{{\"x\":{},\"y\":{},\"width\":{},\"height\":{},\"dpi_scale\":{},\"panel\":{},\"label\":{},\"hover_axis\":{},\"synthetic_running\":{},\"indicator_artwork\":\"{}\",\"items\":[{}]}}\n",state.origin.x,state.origin.y,state.width,state.height,state.scale,panel,label,hover,synthetic_running,state.indicator_artwork(),items))?;
        CoUninitialize();
        return Ok(());
    }
    // Smoke has a separate instance name and never interferes with the real dock.
    let name = if smoke {
        w!("Local\\AegisDock.Smoke")
    } else {
        w!("Local\\AegisDock")
    };
    let mutex = CreateMutexW(None, false, name)?;
    if GetLastError() == ERROR_ALREADY_EXISTS {
        let _ = CloseHandle(mutex);
        return Ok(());
    }
    let instance = GetModuleHandleW(None)?;
    let class = w!("AegisDock.Original.LayeredWindow");
    let wc = WNDCLASSW {
        lpfnWndProc: Some(wndproc),
        hInstance: instance.into(),
        lpszClassName: class,
        hCursor: LoadCursorW(None, IDC_ARROW)?,
        hIcon: LoadIconW(instance, shell::resource_id(1))?,
        ..Default::default()
    };
    if RegisterClassW(&wc) == 0 {
        return Err(Error::from_win32().into());
    }
    let config = startup::load(&path)?;
    let mut state = Box::new(App::new(config, path));
    state.ensure_label_font_loaded();
    state.seed();
    let hwnd = CreateWindowExW(
        WS_EX_LAYERED | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE,
        class,
        w!("AegisDock"),
        WS_POPUP,
        0,
        0,
        1,
        1,
        None,
        None,
        instance,
        Some((&mut *state as *mut App).cast()),
    )?;
    state.hwnd = hwnd;
    // Capture/smoke runs must not change the user's desktop work area.
    if !smoke {
        state.appbar = Some(appbar::AppBar::new(hwnd)?);
        // Register Ctrl+Shift+A global hotkey for the Shield HUD command bar (non-fatal if taken).
        let _ = windows::Win32::UI::Input::KeyboardAndMouse::RegisterHotKey(
            hwnd,
            HUD_HOTKEY_ID,
            windows::Win32::UI::Input::KeyboardAndMouse::MOD_CONTROL
                | windows::Win32::UI::Input::KeyboardAndMouse::MOD_SHIFT
                | windows::Win32::UI::Input::KeyboardAndMouse::MOD_NOREPEAT,
            b'A' as u32,
        );
    }
    DragAcceptFiles(hwnd, true);
    state.reposition();
    state.draw()?;
    let _ = ShowWindow(hwnd, SW_SHOWNOACTIVATE);
    SetTimer(hwnd, 2, 1000, None); // config watcher + autohide checks, no idle redraw
    if smoke {
        let status = state.desktop.status();
        std::fs::write(state.path.with_extension("smoke.json"),format!("{{\"running_tracker\":{},\"shell_hook\":{},\"hotkey_registered\":{},\"eligible_window_count\":{},\"embedded_font_faces\":{}}}\n",status.tracker,status.shell_hook,status.hotkey,status.windows,state.loaded_font_faces()))?;
        SetTimer(hwnd, 3, 1100, None);
    }
    let mut msg = MSG::default();
    loop {
        let result = GetMessageW(&mut msg, None, 0, 0).0;
        if result == 0 {
            break;
        }
        if result == -1 {
            return Err(Error::from_win32().into());
        }
        let _ = TranslateMessage(&msg);
        DispatchMessageW(&msg);
        while IsWindow(hwnd).as_bool() {
            let Some(request) = state.pending_action.take() else {
                break;
            };
            let Some(prepared) = actions::prepare(&mut state, request) else {
                continue;
            };
            state.popup_active = true;
            let scale = state.scale;
            let korean = actions::korean(&state.config.ui_language);
            let outcome = prepared.show(hwnd, scale, korean);
            state.popup_active = false;
            if IsWindow(hwnd).as_bool() {
                actions::apply(&mut state, outcome);
            }
        }
    }
    CoUninitialize();
    let _ = CloseHandle(mutex);
    Ok(())
}

unsafe extern "system" fn wndproc(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    if msg == WM_NCCREATE {
        let create = &*(lp.0 as *const CREATESTRUCTW);
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, create.lpCreateParams as isize);
        return DefWindowProcW(hwnd, msg, wp, lp);
    }
    let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut App;
    if ptr.is_null() {
        return DefWindowProcW(hwnd, msg, wp, lp);
    }
    let app = &mut *ptr;
    if msg == appbar::notification_message() {
        if let Some(bar) = &mut app.appbar {
            if let Err(error) = bar.handle_notification() {
                eprintln!("dock work area: {error}");
            }
        }
        app.reposition();
        let _ = app.draw();
        return LRESULT(0);
    }
    if msg == tray::restart_message() {
        app.tray.invalidate();
        app.tray.sync(hwnd, app.config.behavior.show_tray_icon);
        return LRESULT(0);
    }
    if let Some(changed) = app.desktop.shell_message(msg, wp, lp) {
        if changed && app.config.behavior.show_running_indicator {
            let _ = app.draw();
        }
        return LRESULT(0);
    }
    match msg {
        WM_HOTKEY if wp.0 == HUD_HOTKEY_ID as usize => {
            if !app.popup_active && app.pending_action.is_none() {
                let at = POINT {
                    x: app.origin.x + app.width / 2,
                    y: app.origin.y + app.height / 2,
                };
                app.pending_action = Some(actions::Request::FirewallHud {
                    at,
                    focus_command_bar: true,
                });
            }
        }
        WM_HOTKEY if app.desktop.matches_hotkey(wp) => {
            if !app.popup_active {
                app.toggle_visibility();
            }
        }
        tray::CALLBACK => {
            if lp.0 as u32 == WM_RBUTTONUP {
                input::menu(app);
            } else if lp.0 as u32 == WM_LBUTTONUP {
                if !app.popup_active && app.pending_action.is_none() {
                    let mut at = POINT::default();
                    let _ = GetCursorPos(&mut at);
                    app.pending_action = Some(actions::Request::FirewallHud {
                        at,
                        focus_command_bar: false,
                    });
                }
            } else if lp.0 as u32 == WM_LBUTTONDBLCLK {
                aegis_app::settings::open_for_config(&app.path);
            }
        }
        WM_NCHITTEST => {
            let mut pt = POINT {
                x: lp.0 as i16 as i32,
                y: (lp.0 >> 16) as i16 as i32,
            };
            let _ = windows::Win32::Graphics::Gdi::ScreenToClient(hwnd, &mut pt);
            return LRESULT(if app.surface.hit(pt.x, pt.y) {
                HTCLIENT as isize
            } else {
                HTTRANSPARENT as isize
            });
        }
        WM_MOUSEACTIVATE => return LRESULT(MA_NOACTIVATE as isize),
        WM_MOUSEMOVE => input::mouse_move(app, lp),
        WM_MOUSELEAVE => {
            if app.drag.is_none() {
                app.hover(false);
            }
        }
        WM_LBUTTONDOWN => input::mouse_down(app, lp),
        WM_LBUTTONUP => input::mouse_up(app, lp),
        WM_CAPTURECHANGED | WM_CANCELMODE => input::cancel_drag(app),
        WM_RBUTTONDOWN => input::cancel_drag(app),
        WM_KEYDOWN if wp.0 == windows::Win32::UI::Input::KeyboardAndMouse::VK_ESCAPE.0 as usize => {
            input::cancel_drag(app);
        }
        WM_RBUTTONUP | WM_CONTEXTMENU => input::menu(app),
        WM_DROPFILES => input::drop_files(app, HDROP(wp.0 as *mut _)),
        WM_TIMER => {
            if wp.0 == 3 {
                let _ = DestroyWindow(hwnd);
            } else if app.popup_active {
                return LRESULT(0);
            } else if wp.0 == 2 {
                app.watch();
            } else if wp.0 == 4 {
                app.autohide();
            } else {
                app.animate();
            }
        }
        WM_DPICHANGED | WM_DISPLAYCHANGE => {
            app.reposition();
            let _ = app.draw();
        }
        WM_ERASEBKGND => return LRESULT(1),
        WM_PAINT => {
            let mut ps = windows::Win32::Graphics::Gdi::PAINTSTRUCT::default();
            windows::Win32::Graphics::Gdi::BeginPaint(hwnd, &mut ps);
            let _ = windows::Win32::Graphics::Gdi::EndPaint(hwnd, &ps);
        }
        WM_CLOSE => {
            let _ = DestroyWindow(hwnd);
        }
        WM_DESTROY => {
            let _ = windows::Win32::UI::Input::KeyboardAndMouse::UnregisterHotKey(
                hwnd,
                HUD_HOTKEY_ID,
            );
            if let Some(mut bar) = app.appbar.take() {
                bar.release();
            }
            app.drag = None;
            app.reflow.clear();
            app.desktop.detach();
            app.tray.remove();
            PostQuitMessage(0);
        }
        _ => return DefWindowProcW(hwnd, msg, wp, lp),
    }
    LRESULT(0)
}

pub fn now(start: Instant) -> u64 {
    start.elapsed().as_millis() as u64
}

fn screen_rect(rect: tiny_skia::Rect, origin: POINT) -> String {
    scaled_screen_rect(rect, origin, 1.0)
}

fn scaled_screen_rect(rect: tiny_skia::Rect, origin: POINT, scale: f32) -> String {
    format!(
        "[{}, {}, {}, {}]",
        (rect.left() + origin.x as f32) / scale,
        (rect.top() + origin.y as f32) / scale,
        (rect.right() + origin.x as f32) / scale,
        (rect.bottom() + origin.y as f32) / scale
    )
}
