//! Owned UI requests are handled outside the dock window procedure.
use aegis_core::config::DockItem;
use windows::Win32::Foundation::POINT;
use windows::Win32::{
    Foundation::{HWND, RECT},
    Graphics::Gdi::*,
    UI::WindowsAndMessaging::*,
};

pub enum Request {
    Menu {
        at: POINT,
        model: crate::menu::Model,
        selected: Option<DockItem>,
    },
    Item {
        at: POINT,
        item: DockItem,
        preview: bool,
    },
    FirewallHud {
        at: POINT,
        focus_command_bar: bool,
    },
}

pub enum Prepared {
    Menu {
        at: POINT,
        model: crate::menu::Model,
        selected: Option<DockItem>,
    },
    Windows {
        anchor: RECT,
        item: DockItem,
        windows: Vec<HWND>,
    },
    FirewallHud {
        at: POINT,
        config: Box<aegis_core::config::DockConfig>,
        path: std::path::PathBuf,
        focus_command_bar: bool,
    },
}

pub enum Outcome {
    Menu(u32, Option<DockItem>),
    Window(DockItem, HWND),
    LaunchItemIndex(usize),
    Cancelled,
}

unsafe fn item_anchor(app: &crate::app::App, id: u64, fallback: POINT) -> RECT {
    let mut origin = POINT::default();
    if ClientToScreen(app.hwnd, &mut origin).as_bool() {
        if let Some(rect) = app
            .config
            .items
            .iter()
            .position(|item| item.id == id)
            .and_then(|index| app.bounds.get(index))
        {
            return RECT {
                left: origin.x + rect.left().floor() as i32,
                right: origin.x + rect.right().ceil() as i32,
                top: origin.y + rect.top().floor() as i32,
                bottom: origin.y + rect.bottom().ceil() as i32,
            };
        }
    }
    RECT {
        left: fallback.x,
        right: fallback.x.saturating_add(1),
        top: fallback.y,
        bottom: fallback.y.saturating_add(1),
    }
}

/// This function never starts a nested message loop.
pub unsafe fn prepare(app: &mut crate::app::App, request: Request) -> Option<Prepared> {
    match request {
        Request::Menu {
            at,
            model,
            selected,
        } => Some(Prepared::Menu {
            at,
            model,
            selected,
        }),
        Request::FirewallHud {
            at,
            focus_command_bar,
        } => Some(Prepared::FirewallHud {
            at,
            config: Box::new(app.config.clone()),
            path: app.path.clone(),
            focus_command_bar,
        }),
        Request::Item { at, item, preview } => {
            let current = app.config.items.iter().find(|entry| entry.id == item.id)?;
            if current.kind != item.kind {
                return None;
            }
            let item = current.clone();
            let anchor = item_anchor(app, item.id, at);
            if preview
                || item
                    .open_running
                    .unwrap_or(app.config.behavior.open_running)
            {
                match app.desktop.matched_windows(&item) {
                    Ok(windows) if !windows.is_empty() && (preview || windows.len() > 1) => {
                        return Some(Prepared::Windows {
                            anchor,
                            item,
                            windows,
                        });
                    }
                    Ok(windows) if !windows.is_empty() => {
                        if let Err(error) = app
                            .desktop
                            .activate_existing(&item, app.config.behavior.open_running)
                        {
                            eprintln!("activate window: {error}");
                        }
                        return None;
                    }
                    Ok(_) => {}
                    Err(error) => {
                        eprintln!("find running windows: {error}");
                        return None;
                    }
                }
            }
            if !preview {
                crate::input::launch(app, &item);
            }
            None
        }
    }
}

impl Prepared {
    /// No reference to App may survive across this nested message loop.
    pub unsafe fn show(self, owner: HWND, scale: f32, korean: bool) -> Outcome {
        match self {
            Self::Menu {
                at,
                model,
                selected,
            } => {
                let command = crate::popup::show(owner, at, model, scale).unwrap_or_else(|error| {
                    eprintln!("menu: {error}");
                    0
                });
                Outcome::Menu(command, selected)
            }
            Self::Windows {
                anchor,
                item,
                windows,
            } => {
                let mut info = MONITORINFO {
                    cbSize: std::mem::size_of::<MONITORINFO>() as u32,
                    ..Default::default()
                };
                let monitor = MonitorFromRect(&anchor, MONITOR_DEFAULTTONEAREST);
                if !GetMonitorInfoW(monitor, &mut info).as_bool() {
                    return Outcome::Cancelled;
                }
                let (mut dx, mut dy) = ((scale * 96.0) as u32, (scale * 96.0) as u32);
                let _ = windows::Win32::UI::HiDpi::GetDpiForMonitor(
                    monitor,
                    windows::Win32::UI::HiDpi::MDT_EFFECTIVE_DPI,
                    &mut dx,
                    &mut dy,
                );
                match crate::window_preview::show(
                    owner,
                    anchor,
                    info.rcWork,
                    dx as f32 / 96.0,
                    &windows,
                    korean,
                ) {
                    Ok(Some(window)) => Outcome::Window(item, window),
                    Ok(None) => Outcome::Cancelled,
                    Err(error) => {
                        eprintln!("window preview: {error}");
                        // A failed popup can still use the existing window-cycle action.
                        if let Err(error) = aegis_win::activate_or_cycle(&windows) {
                            eprintln!("activate window: {error}");
                        }
                        Outcome::Cancelled
                    }
                }
            }
            Self::FirewallHud {
                at,
                config,
                path,
                focus_command_bar,
            } => match crate::hud::show(owner, at, *config, path, scale, focus_command_bar) {
                Ok(Some(idx)) => Outcome::LaunchItemIndex(idx),
                Ok(None) => Outcome::Cancelled,
                Err(error) => {
                    eprintln!("firewall hud: {error}");
                    Outcome::Cancelled
                }
            },
        }
    }
}

pub unsafe fn apply(app: &mut crate::app::App, outcome: Outcome) {
    match outcome {
        Outcome::Menu(command, item) => crate::input::apply_menu(app, command, item),
        Outcome::Window(item, chosen) => {
            // Revalidate identity after the popup; HWNDs can disappear or be reused.
            if let Some(item) = app
                .config
                .items
                .iter()
                .find(|entry| entry.id == item.id)
                .cloned()
            {
                if app
                    .desktop
                    .matched_windows(&item)
                    .is_ok_and(|windows| windows.contains(&chosen))
                {
                    if let Err(error) = aegis_win::activate_or_cycle(&[chosen]) {
                        eprintln!("activate selected window: {error}");
                    }
                }
            }
        }
        Outcome::LaunchItemIndex(idx) => {
            if let Some(item) = app
                .config
                .items
                .iter()
                .filter(|entry| {
                    matches!(entry.kind, aegis_core::config::ItemKind::Shortcut { .. })
                })
                .nth(idx)
                .cloned()
            {
                crate::input::launch(app, &item);
            }
        }
        Outcome::Cancelled => {}
    }
    if !IsWindow(app.hwnd).as_bool() {
        return;
    }
    let mut cursor = POINT::default();
    let cursor =
        if GetCursorPos(&mut cursor).is_ok() && ScreenToClient(app.hwnd, &mut cursor).as_bool() {
            Some(cursor)
        } else {
            None
        };
    app.settle_drag_pointer(cursor, crate::now(app.start));
    SetTimer(app.hwnd, 1, 16, None);
    let _ = app.draw();
}

pub unsafe fn korean(language: &str) -> bool {
    language == "ko"
        || (language == "auto"
            && (windows::Win32::Globalization::GetUserDefaultUILanguage() & 0x3ff == 0x12
                || windows::Win32::Globalization::GetUserDefaultLangID() & 0x3ff == 0x12))
}
