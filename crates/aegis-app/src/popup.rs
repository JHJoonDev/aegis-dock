use crate::{
    graphics::Surface,
    menu::{Layout, Model},
};
use tiny_skia::Rect;
use windows::{
    core::*,
    Win32::{
        Foundation::*,
        Graphics::Gdi::*,
        System::LibraryLoader::*,
        UI::{HiDpi::*, Input::KeyboardAndMouse::*, WindowsAndMessaging::*},
    },
};

struct Popup {
    hwnd: HWND,
    model: Model,
    layout: Layout,
    origin: POINT,
    surface: Surface,
    selected: Option<usize>,
    selected_edge: Option<usize>,
    open: bool,
    closed: bool,
    command: u32,
}

pub unsafe fn show(owner: HWND, at: POINT, model: Model, fallback_scale: f32) -> Result<u32> {
    show_impl(owner, at, model, fallback_scale, false)
}

unsafe fn show_impl(
    owner: HWND,
    at: POINT,
    model: Model,
    fallback_scale: f32,
    hidden_smoke: bool,
) -> Result<u32> {
    let previous = if hidden_smoke {
        None
    } else {
        Some(GetForegroundWindow())
    };
    let instance = GetModuleHandleW(None)?;
    let class = w!("AegisDock.FluentPopup.v2");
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
    let (layout, origin) = placement(&model, at, fallback_scale);
    let mut popup = Box::new(Popup {
        hwnd: HWND::default(),
        model,
        layout,
        origin,
        surface: Surface::default(),
        selected: None,
        selected_edge: None,
        open: false,
        closed: false,
        command: 0,
    });
    let hwnd = CreateWindowExW(
        WS_EX_LAYERED | WS_EX_TOOLWINDOW | WS_EX_TOPMOST,
        class,
        w!("AegisDock menu"),
        WS_POPUP,
        origin.x,
        origin.y,
        popup.layout.width,
        popup.layout.height,
        owner,
        None,
        instance,
        Some((&mut *popup as *mut Popup).cast()),
    )?;
    popup.hwnd = hwnd;
    popup.redraw()?;
    if hidden_smoke {
        PostMessageW(hwnd, WM_CLOSE, WPARAM(0), LPARAM(0))?;
    } else {
        let _ = ShowWindow(hwnd, SW_SHOWNORMAL);
        let _ = SetForegroundWindow(hwnd);
        let _ = SetFocus(hwnd);
        SetCapture(hwnd);
    }
    let mut message = MSG::default();
    loop {
        // DispatchMessage updates the state through the stable window userdata pointer.
        if popup.closed {
            break;
        }
        let status = GetMessageW(&mut message, None, 0, 0).0;
        if status == -1 {
            return Err(Error::from_win32());
        }
        if status == 0 {
            PostQuitMessage(message.wParam.0 as i32);
            break;
        }
        let _ = TranslateMessage(&message);
        DispatchMessageW(&message);
    }
    let command = popup.command;
    if GetCapture() == hwnd {
        let _ = ReleaseCapture();
    }
    if IsWindow(hwnd).as_bool() {
        let _ = DestroyWindow(hwnd);
    }
    if let Some(previous) = previous {
        let foreground = GetForegroundWindow();
        if (foreground == owner || foreground == hwnd || foreground.is_invalid())
            && IsWindow(previous).as_bool()
        {
            let _ = SetForegroundWindow(previous);
        }
    }
    Ok(command)
}

unsafe fn placement(model: &Model, at: POINT, fallback: f32) -> (Layout, POINT) {
    let monitor = MonitorFromPoint(at, MONITOR_DEFAULTTONEAREST);
    let mut info = MONITORINFO {
        cbSize: std::mem::size_of::<MONITORINFO>() as u32,
        ..Default::default()
    };
    let _ = GetMonitorInfoW(monitor, &mut info);
    let (mut dx, mut dy) = ((96.0 * fallback) as u32, (96.0 * fallback) as u32);
    let _ = GetDpiForMonitor(monitor, MDT_EFFECTIVE_DPI, &mut dx, &mut dy);
    let scale = (dx as f32 / 96.0).max(0.5);
    let shadow = 16.0 * scale;
    let preview = Layout::preview(model, scale);
    let work = info.rcWork;
    let x = (at.x as f32).clamp(
        work.left as f32 + shadow,
        (work.right as f32 - preview.root.width() - shadow).max(work.left as f32 + shadow),
    );
    let y = (at.y as f32).clamp(
        work.top as f32 + shadow,
        (work.bottom as f32 - preview.root.height() - shadow).max(work.top as f32 + shadow),
    );
    let sx = if x + preview.root.width() + 4.0 * scale + preview.edges.width() + shadow
        <= work.right as f32
    {
        x + preview.root.width() + 4.0 * scale
    } else {
        x - preview.edges.width() - 4.0 * scale
    };
    let sy = (y + preview.edges.top() - preview.root.top()).clamp(
        work.top as f32 + shadow,
        (work.bottom as f32 - preview.edges.height() - shadow).max(work.top as f32 + shadow),
    );
    let left = (x.min(sx) - shadow).floor() as i32;
    let top = (y.min(sy) - shadow).floor() as i32;
    let right = (x + preview.root.width()).max(sx + preview.edges.width()) + shadow;
    let bottom = (y + preview.root.height()).max(sy + preview.edges.height()) + shadow;
    (
        Layout {
            width: (right - left as f32).ceil() as i32,
            height: (bottom - top as f32).ceil() as i32,
            root: Rect::from_xywh(
                x - left as f32,
                y - top as f32,
                preview.root.width(),
                preview.root.height(),
            )
            .unwrap(),
            edges: Rect::from_xywh(
                sx - left as f32,
                sy - top as f32,
                preview.edges.width(),
                preview.edges.height(),
            )
            .unwrap(),
            scale,
        },
        POINT { x: left, y: top },
    )
}

impl Popup {
    unsafe fn redraw(&mut self) -> Result<()> {
        let image = crate::popup_paint::render(
            &self.model,
            &self.layout,
            self.selected,
            self.selected_edge,
            self.open,
        )?;
        self.surface.present(self.hwnd, &image, self.origin)
    }
    unsafe fn finish(&mut self, command: u32) {
        if self.closed {
            return;
        }
        self.command = command;
        self.closed = true;
        if GetCapture() == self.hwnd {
            let _ = ReleaseCapture();
        }
        let _ = DestroyWindow(self.hwnd);
    }
    unsafe fn moved(&mut self, point: POINT) {
        let old = (self.selected, self.selected_edge, self.open);
        if let Some(index) = self.layout.hit(&self.model.root, self.layout.root, point) {
            self.selected = self.model.root[index].enabled.then_some(index);
            self.open = self.model.root[index].enabled && self.model.root[index].submenu;
            self.selected_edge = None;
        } else if self.open
            && self
                .layout
                .hit(&self.model.edges, self.layout.edges, point)
                .is_some()
        {
            self.selected_edge = self.layout.hit(&self.model.edges, self.layout.edges, point);
        } else if inside(self.layout.root, point) {
            self.selected = None;
            self.selected_edge = None;
            self.open = false;
        }
        if old != (self.selected, self.selected_edge, self.open) {
            if let Err(error) = self.redraw() {
                eprintln!("popup render: {error}");
                self.finish(0);
            }
        }
    }
    unsafe fn clicked(&mut self, point: POINT) {
        if self.open {
            if let Some(index) = self.layout.hit(&self.model.edges, self.layout.edges, point) {
                self.finish(self.model.edges[index].id);
                return;
            }
        }
        if let Some(index) = self.layout.hit(&self.model.root, self.layout.root, point) {
            let row = &self.model.root[index];
            if !row.enabled {
                return;
            }
            if row.submenu {
                self.open = true;
                self.selected = Some(index);
                self.selected_edge = Some(0);
                let _ = self.redraw();
            } else {
                self.finish(row.id);
            }
        } else {
            self.finish(0);
        }
    }
    unsafe fn key(&mut self, key: u16) {
        if key == VK_ESCAPE.0 {
            if self.open {
                self.open = false;
                self.selected_edge = None;
                let _ = self.redraw();
            } else {
                self.finish(0);
            }
            return;
        }
        if key == VK_LEFT.0 {
            self.open = false;
            self.selected_edge = None;
            let _ = self.redraw();
            return;
        }
        if key == VK_RIGHT.0 || key == VK_RETURN.0 {
            if self.open && key == VK_RETURN.0 {
                if let Some(index) = self.selected_edge {
                    self.finish(self.model.edges[index].id);
                    return;
                }
            }
            if let Some(index) = self.selected {
                let row = &self.model.root[index];
                if row.submenu {
                    self.open = true;
                    self.selected_edge =
                        self.model.edges.iter().position(|r| r.checked).or(Some(0));
                    let _ = self.redraw();
                } else if key == VK_RETURN.0 && row.enabled {
                    self.finish(row.id);
                }
            }
            return;
        }
        if key == VK_UP.0 || key == VK_DOWN.0 || key == VK_TAB.0 {
            let direction = if key == VK_UP.0 { -1 } else { 1 };
            if self.open {
                self.selected_edge = next(&self.model.edges, self.selected_edge, direction);
            } else {
                self.selected = next(&self.model.root, self.selected, direction);
            }
            let _ = self.redraw();
        }
    }
}
impl Drop for Popup {
    fn drop(&mut self) {
        unsafe {
            if IsWindow(self.hwnd).as_bool() {
                self.finish(0);
            }
        }
    }
}

fn next(rows: &[crate::menu::Row], selected: Option<usize>, direction: isize) -> Option<usize> {
    let n = rows.len() as isize;
    let initial = selected
        .map(|i| i as isize)
        .unwrap_or(if direction > 0 { -1 } else { 0 });
    (1..=n)
        .map(|step| (initial + direction * step).rem_euclid(n) as usize)
        .find(|i| rows[*i].enabled && !rows[*i].separator)
}
fn inside(rect: Rect, point: POINT) -> bool {
    point.x as f32 >= rect.left()
        && (point.x as f32) < rect.right()
        && point.y as f32 >= rect.top()
        && (point.y as f32) < rect.bottom()
}
fn point(lp: LPARAM) -> POINT {
    POINT {
        x: lp.0 as i16 as i32,
        y: (lp.0 >> 16) as i16 as i32,
    }
}

unsafe extern "system" fn wndproc(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    if msg == WM_NCCREATE {
        let create = &*(lp.0 as *const CREATESTRUCTW);
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, create.lpCreateParams as isize);
        return DefWindowProcW(hwnd, msg, wp, lp);
    }
    let pointer = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut Popup;
    if pointer.is_null() {
        return DefWindowProcW(hwnd, msg, wp, lp);
    }
    let popup = &mut *pointer;
    if msg == WM_NCDESTROY {
        popup.closed = true;
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
        return DefWindowProcW(hwnd, msg, wp, lp);
    }
    if popup.closed {
        return DefWindowProcW(hwnd, msg, wp, lp);
    }
    match msg {
        WM_MOUSEMOVE => popup.moved(point(lp)),
        WM_LBUTTONDOWN => {
            let p = point(lp);
            if !inside(popup.layout.root, p) && !(popup.open && inside(popup.layout.edges, p)) {
                popup.finish(0);
            }
        }
        WM_LBUTTONUP => popup.clicked(point(lp)),
        WM_KEYDOWN => popup.key(wp.0 as u16),
        WM_ACTIVATE if wp.0 as u16 == WA_INACTIVE as u16 => popup.finish(0),
        WM_CAPTURECHANGED | WM_KILLFOCUS | WM_CLOSE | WM_DISPLAYCHANGE => popup.finish(0),
        WM_ERASEBKGND => return LRESULT(1),
        _ => return DefWindowProcW(hwnd, msg, wp, lp),
    }
    LRESULT(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn hidden_popup_creates_renders_and_closes_without_user_input() {
        let model = Model::localized(&aegis_core::config::DockConfig::default(), true, true, true);
        assert_eq!(
            unsafe { show_impl(HWND::default(), POINT { x: 800, y: 600 }, model, 1.25, true) }
                .unwrap(),
            0
        );
    }
    #[test]
    fn keyboard_navigation_skips_disabled_rows_and_separators() {
        let model = Model::localized(
            &aegis_core::config::DockConfig::default(),
            false,
            true,
            true,
        );
        assert_eq!(next(&model.root, None, 1), Some(0));
        assert_eq!(next(&model.root, Some(0), 1), Some(4));
        assert_eq!(next(&model.root, Some(4), -1), Some(0));
        assert_eq!(next(&model.root, Some(0), -1), Some(9));
    }
}
