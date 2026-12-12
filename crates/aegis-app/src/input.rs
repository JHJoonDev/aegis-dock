use crate::{
    app::App,
    drag::{Drag, Gesture, Sample},
    now, shell,
};
use aegis_core::config::{DockItem, Edge, ItemKind};
use std::path::Path;
use windows::Win32::{
    Foundation::*,
    Graphics::Gdi::{ClientToScreen, ScreenToClient},
    UI::{Input::KeyboardAndMouse::*, Shell::*, WindowsAndMessaging::*},
};

fn point(lp: LPARAM) -> POINT {
    POINT {
        x: lp.0 as i16 as i32,
        y: (lp.0 >> 16) as i16 as i32,
    }
}

pub unsafe fn mouse_move(app: &mut App, lp: LPARAM) {
    let pt = point(lp);
    let mut track = TRACKMOUSEEVENT {
        cbSize: std::mem::size_of::<TRACKMOUSEEVENT>() as u32,
        dwFlags: TME_LEAVE,
        hwndTrack: app.hwnd,
        ..Default::default()
    };
    let _ = TrackMouseEvent(&mut track);
    if app.drag.is_some() {
        let mut screen = pt;
        if !ClientToScreen(app.hwnd, &mut screen).as_bool() {
            cancel_drag(app);
            return;
        }
        if !update_drag_position(app, pt, screen) {
            return;
        }
    } else {
        app.hover(true);
        app.pointer = Some((if app.horizontal { pt.x } else { pt.y }) as f32 - app.rest_start());
        app.hovered = app
            .at(pt)
            .filter(|i| !matches!(app.config.items[*i].kind, ItemKind::Separator));
    }
    if let Err(error) = app.draw() {
        eprintln!("drag render: {error}");
        cancel_drag(app);
    }
}

unsafe fn update_drag_position(app: &mut App, client: POINT, screen: POINT) -> bool {
    let Some(drag) = &mut app.drag else {
        return false;
    };
    drag.gesture
        .update(tiny_skia::Point::from_xy(screen.x as f32, screen.y as f32));
    let moved = drag.gesture.moved;
    if moved && app.config.behavior.lock_items {
        cancel_drag(app);
        return false;
    }
    app.hover(app.surface.hit(client.x, client.y));
    app.pointer =
        Some((if app.horizontal { client.x } else { client.y }) as f32 - app.rest_start());
    app.hovered = if moved {
        None
    } else {
        app.at(client)
            .filter(|i| !matches!(app.config.items[*i].kind, ItemKind::Separator))
    };
    true
}

/// SetCapture does not guarantee outside-window messages for a background tool window.
/// Poll only while a genuine mouse-down gesture exists; capture-loss is a separate cancel event.
pub unsafe fn drag_tick(app: &mut App) -> bool {
    if app.drag.is_none() {
        return false;
    }
    let mut screen = POINT::default();
    if GetCursorPos(&mut screen).is_err() {
        cancel_drag(app);
        return true;
    }
    let mut client = screen;
    if !ScreenToClient(app.hwnd, &mut client).as_bool() {
        cancel_drag(app);
        return true;
    }
    // Async key state reports physical buttons; WM_LBUTTONDOWN uses the logical primary button.
    let primary_button = if GetSystemMetrics(SM_SWAPBUTTON) != 0 {
        VK_RBUTTON
    } else {
        VK_LBUTTON
    };
    let held = GetAsyncKeyState(primary_button.0 as i32) < 0;
    let sample = app.drag.as_mut().unwrap().gesture.sample(
        tiny_skia::Point::from_xy(screen.x as f32, screen.y as f32),
        held,
    );
    if sample == Sample::Released {
        finish_drag(app, client, screen);
        return true;
    }
    !update_drag_position(app, client, screen)
}

pub unsafe fn mouse_down(app: &mut App, lp: LPARAM) {
    if app.popup_active || app.pending_action.is_some() {
        return;
    }
    cancel_drag(app);
    let pt = point(lp);
    if let Some(index) = app.at(pt) {
        let Some((image, rect)) = app.drag_image(index) else {
            return;
        };
        let mut origin = POINT::default();
        let _ = ClientToScreen(app.hwnd, &mut origin);
        let screen = |r: tiny_skia::Rect| {
            tiny_skia::Rect::from_xywh(
                r.x() + origin.x as f32,
                r.y() + origin.y as f32,
                r.width(),
                r.height(),
            )
            .unwrap()
        };
        let cursor = tiny_skia::Point::from_xy((pt.x + origin.x) as f32, (pt.y + origin.y) as f32);
        let slots = app
            .config
            .items
            .iter()
            .zip(&app.bounds)
            .map(|(item, r)| (item.id, screen(*r)))
            .collect();
        let gesture = Gesture::new(
            app.config.items[index].id,
            cursor,
            screen(rect),
            slots,
            app.scale,
            app.horizontal,
        );
        app.reflow.seed(
            app.config
                .items
                .iter()
                .zip(&app.bounds)
                .map(|(item, r)| (item.id, *r)),
            now(app.start),
        );
        app.drag = Some(Drag::new(gesture, image));
        app.bounce = None;
        SetCapture(app.hwnd);
        SetTimer(app.hwnd, 1, 16, None);
    }
}

/// Cancellation never writes the preview ordering and disposes the cursor overlay first.
pub unsafe fn cancel_drag(app: &mut App) {
    let Some(drag) = app.drag.take() else {
        return;
    };
    if !drag.gesture.moved {
        app.reflow.clear();
    }
    drop(drag);
    if !app.hwnd.0.is_null() && GetCapture() == app.hwnd {
        let _ = ReleaseCapture();
    }
    refresh_drag_pointer(app);
}

unsafe fn refresh_drag_pointer(app: &mut App) {
    if app.hwnd.0.is_null() {
        app.settle_drag_pointer(None, now(app.start));
        return;
    }
    // Restore/reflow and present first: capture may have left a gap or changed the window origin.
    let _ = app.draw();
    let mut cursor = POINT::default();
    let cursor =
        if GetCursorPos(&mut cursor).is_ok() && ScreenToClient(app.hwnd, &mut cursor).as_bool() {
            Some(cursor)
        } else {
            None
        };
    app.settle_drag_pointer(cursor, now(app.start));
    SetTimer(app.hwnd, 1, 16, None);
    let _ = app.draw();
}

pub unsafe fn mouse_up(app: &mut App, lp: LPARAM) {
    let client = point(lp);
    let mut screen = client;
    if !ClientToScreen(app.hwnd, &mut screen).as_bool() {
        cancel_drag(app);
        return;
    }
    finish_drag(app, client, screen);
}

/// Both WM_LBUTTONUP and the timer's physical release use this one finalization path.
unsafe fn finish_drag(app: &mut App, pt: POINT, screen: POINT) {
    let Some(mut drag) = app.drag.take() else {
        return;
    };
    drag.gesture
        .update(tiny_skia::Point::from_xy(screen.x as f32, screen.y as f32));
    let (id, moved) = (drag.gesture.id, drag.gesture.moved);
    let removing = moved && !drag.gesture.near && !app.config.behavior.lock_items;
    let changed = !removing && drag.gesture.apply_to(&mut app.config);
    drop(drag);
    if GetCapture() == app.hwnd {
        let _ = ReleaseCapture();
    }
    if moved {
        app.hovered = None;
        let changed = if removing {
            app.delete_item(id)
        } else {
            changed
        };
        if changed {
            if !removing {
                app.save();
            }
            app.reposition();
        }
        refresh_drag_pointer(app);
    } else {
        app.reflow.clear();
        refresh_drag_pointer(app);
        let Some(index) = app.at(pt) else {
            return;
        };
        if app.config.items[index].id != id {
            return;
        }
        app.reflow.clear();
        if matches!(app.config.items[index].kind, ItemKind::Separator) {
            return;
        }
        if matches!(&app.config.items[index].kind,ItemKind::Shortcut {target,..} if target.eq_ignore_ascii_case("[Settings]"))
        {
            aegis_app::settings::open_for_config(&app.path);
            return;
        }
        app.pending_action = Some(crate::actions::Request::Item {
            at: screen,
            item: app.config.items[index].clone(),
            preview: false,
        });
    }
}

pub unsafe fn launch(app: &mut App, item: &DockItem) {
    match shell::launch(item) {
        Ok(Some(process)) => app.processes.push((item.id, process)),
        Ok(None) => {}
        Err(error) => {
            eprintln!("launch: {error}");
            return;
        }
    }
    let _ = app.draw();
    if app.config.behavior.launch_animation {
        app.bounce = Some((item.id, now(app.start)));
        SetTimer(app.hwnd, 1, 16, None);
    }
}

fn insertion(app: &App, pt: POINT) -> usize {
    let axis = if app.horizontal { pt.x } else { pt.y } as f32;
    app.bounds
        .iter()
        .position(|r| {
            axis < if app.horizontal {
                r.x() + r.width() / 2.0
            } else {
                r.y() + r.height() / 2.0
            }
        })
        .unwrap_or(app.config.items.len())
}

pub unsafe fn drop_files(app: &mut App, drop: HDROP) {
    if app.config.behavior.lock_items {
        DragFinish(drop);
        return;
    }
    let mut pt = POINT::default();
    let _ = DragQueryPoint(drop, &mut pt);
    let index = insertion(app, pt);
    let count = DragQueryFileW(drop, u32::MAX, None);
    for (offset, i) in (0..count).enumerate() {
        let size = DragQueryFileW(drop, i, None);
        let mut text = vec![0u16; size as usize + 1];
        DragQueryFileW(drop, i, Some(&mut text));
        let target = String::from_utf16_lossy(&text[..size as usize]);
        let label = Path::new(&target)
            .file_stem()
            .unwrap_or_default()
            .to_string_lossy()
            .into_owned();
        app.config.add_item(
            DockItem {
                id: 0,
                label,
                kind: ItemKind::Shortcut {
                    target,
                    args: String::new(),
                    workdir: String::new(),
                },
                icon: None,
                icon_index: 0,
                ..Default::default()
            },
            Some(index + offset),
        );
    }
    DragFinish(drop);
    app.save();
    app.reposition();
    let _ = app.draw();
}

pub unsafe fn menu(app: &mut App) {
    if app.popup_active || app.pending_action.is_some() {
        return;
    }
    cancel_drag(app);
    let mut pt = POINT::default();
    let _ = GetCursorPos(&mut pt);
    let mut client = pt;
    let _ = ScreenToClient(app.hwnd, &mut client);
    let selected = app.at(client);
    let selected_item = selected
        .and_then(|index| app.config.items.get(index))
        .cloned();
    let mut model = crate::menu::Model::new(&app.config, selected.is_some());
    let preview = selected_item.as_ref().is_some_and(|item| {
        app.desktop
            .matched_windows(item)
            .is_ok_and(|windows| !windows.is_empty())
    });
    model.add_actions(
        crate::actions::korean(&app.config.ui_language),
        app.undo.can_undo() && !app.config.behavior.lock_items,
        preview,
    );
    model.add_firewall_action(crate::actions::korean(&app.config.ui_language));
    if selected_item.as_ref().is_some_and(|item| item.is_recycle_bin()) {
        model.add_recycle_action(
            crate::actions::korean(&app.config.ui_language),
            shell::recycle_nonempty(),
        );
    }
    app.pending_action = Some(crate::actions::Request::Menu {
        at: pt,
        model,
        selected: selected_item,
    });
}

pub unsafe fn apply_menu(app: &mut App, command: u32, selected_item: Option<DockItem>) {
    let mut changed = true;
    match command {
        1 => {
            changed = false;
            if let Some(item) = selected_item.as_ref() {
                if let ItemKind::Shortcut { target, .. } = &item.kind {
                    let args = format!("/select,\"{target}\"");
                    let _ = shell::execute("explorer.exe", &args, "");
                }
            }
        }
        2 => {
            changed = false;
            if let Some(item) = selected_item.as_ref() {
                if !app.config.behavior.lock_items {
                    changed = app.delete_item(item.id);
                }
            }
        }
        8 => changed = app.restore_item(),
        3 => app.config.behavior.lock_items = !app.config.behavior.lock_items,
        4 => app.config.behavior.autohide = !app.config.behavior.autohide,
        5 => {
            changed = false;
            let _ = shell::execute("notepad.exe", &format!("\"{}\"", app.path.display()), "");
        }
        6 => {
            let _ = DestroyWindow(app.hwnd);
            return;
        }
        7 => {
            changed = false;
            aegis_app::settings::open_for_config(&app.path);
        }
        9 => {
            changed = false;
            if let Some(item) = selected_item {
                let mut at = POINT::default();
                let _ = GetCursorPos(&mut at);
                app.pending_action = Some(crate::actions::Request::Item {
                    at,
                    item,
                    preview: true,
                });
            }
        }
        14 => {
            changed = false;
            // Windows shows its own confirmation dialog before deleting.
            if shell::empty_recycle_bin(app.hwnd) {
                app.refresh_recycle_state();
            }
        }
        15 => {
            changed = false;
            let mut at = POINT::default();
            let _ = GetCursorPos(&mut at);
            app.pending_action = Some(crate::actions::Request::FirewallHud {
                at,
                focus_command_bar: false,
            });
        }
        10 => app.config.edge = Edge::Bottom,
        11 => app.config.edge = Edge::Top,
        12 => app.config.edge = Edge::Left,
        13 => app.config.edge = Edge::Right,
        _ => changed = false,
    }
    app.leave_at = now(app.start);
    if changed {
        if command != 2 && command != 8 {
            app.save();
        }
        app.reposition();
        let _ = app.draw();
    }
}
