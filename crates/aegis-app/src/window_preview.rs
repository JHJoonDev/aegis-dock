//! Standalone, non-layered DWM destination. Call with an owned snapshot, with app input/timers
//! suspended and no live `&mut App`: the modal loop dispatches messages on the calling thread.
use windows::{
    core::*,
    Win32::{
        Foundation::*,
        Graphics::{Dwm::*, Gdi::*},
        System::LibraryLoader::*,
        UI::{Input::KeyboardAndMouse::*, WindowsAndMessaging::*},
    },
};

const TIMER: usize = 1;

struct Thumbnail(isize);
impl Drop for Thumbnail {
    fn drop(&mut self) {
        unsafe {
            let _ = DwmUnregisterThumbnail(self.0);
        }
    }
}

/// Dropped after Popup::drop has released capture, DWM relationships and the destination HWND.
/// Armed before ShowWindow (which itself may activate), so all error/early returns are covered.
struct ForegroundRestore {
    previous: Option<(HWND, u32)>,
    owner: HWND,
    popup: HWND,
    armed: bool,
}
impl ForegroundRestore {
    unsafe fn new(owner: HWND, hidden: bool) -> Self {
        let previous = if hidden {
            None
        } else {
            let hwnd = GetForegroundWindow();
            let mut process = 0;
            (GetWindowThreadProcessId(hwnd, Some(&mut process)) != 0).then_some((hwnd, process))
        };
        Self {
            previous,
            owner,
            popup: HWND::default(),
            armed: false,
        }
    }
}
impl Drop for ForegroundRestore {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        let Some((previous, original_process)) = self.previous else {
            return;
        };
        unsafe {
            let current = GetForegroundWindow();
            let mut process = 0;
            let valid = IsWindow(previous).as_bool()
                && GetWindowThreadProcessId(previous, Some(&mut process)) != 0
                && process == original_process;
            if should_restore_foreground(previous, current, self.owner, self.popup, valid, true) {
                let _ = SetForegroundWindow(previous);
            }
        }
    }
}

fn should_restore_foreground(
    previous: HWND,
    current: HWND,
    owner: HWND,
    popup: HWND,
    valid: bool,
    cancelled: bool,
) -> bool {
    cancelled
        && valid
        && !previous.is_invalid()
        && current != previous
        && (current == owner || current == popup || current.is_invalid())
}

struct Entry {
    hwnd: HWND,
    process: u32,
    title: String,
}
impl Entry {
    unsafe fn valid(&self) -> bool {
        let mut process = 0;
        IsWindow(self.hwnd).as_bool()
            && IsWindowVisible(self.hwnd).as_bool()
            && GetWindowThreadProcessId(self.hwnd, Some(&mut process)) != 0
            && process == self.process
    }
}

#[derive(Clone, Copy)]
struct Layout {
    origin: POINT,
    width: i32,
    height: i32,
    columns: usize,
    rows: usize,
    pad: i32,
    gap: i32,
    header: i32,
    footer: i32,
    card_width: i32,
    card_height: i32,
}
impl Layout {
    fn new(anchor: RECT, work: RECT, scale: f32, count: usize) -> Self {
        let scale = if scale.is_finite() {
            scale.clamp(0.5, 8.0)
        } else {
            1.0
        };
        let px = |value: f32| (value * scale).round().max(1.0) as i32;
        let available_width = (work.right - work.left).max(1);
        let available_height = (work.bottom - work.top).max(1);
        let pad = px(12.0).min((available_width / 8).max(1));
        let gap = px(10.0);
        let header = px(36.0).min(available_height / 4);
        let footer = px(32.0).min(available_height / 4);
        let columns = (((available_width - pad * 2 + gap) / (px(236.0) + gap)).max(1) as usize)
            .min(3)
            .min(count.max(1));
        let rows = (((available_height - header - footer - pad * 2 + gap) / (px(180.0) + gap))
            .max(1) as usize)
            .min(2)
            .min(count.max(1).div_ceil(columns));
        let width = (pad * 2 + columns as i32 * px(236.0) + columns.saturating_sub(1) as i32 * gap)
            .min(available_width);
        let height = (header
            + footer
            + pad * 2
            + rows as i32 * px(180.0)
            + rows.saturating_sub(1) as i32 * gap)
            .min(available_height);
        let card_width =
            ((width - pad * 2 - columns.saturating_sub(1) as i32 * gap) / columns as i32).max(1);
        let card_height =
            ((height - header - footer - pad * 2 - rows.saturating_sub(1) as i32 * gap)
                / rows as i32)
                .max(1);
        let x = anchor.left + (anchor.right - anchor.left - width) / 2;
        let y = anchor.top + (anchor.bottom - anchor.top - height) / 2;
        let candidates = [
            POINT {
                x,
                y: anchor.top - gap - height,
            },
            POINT {
                x,
                y: anchor.bottom + gap,
            },
            POINT {
                x: anchor.right + gap,
                y,
            },
            POINT {
                x: anchor.left - gap - width,
                y,
            },
        ];
        let origin = candidates
            .into_iter()
            .map(|at| POINT {
                x: at.x.clamp(work.left, (work.right - width).max(work.left)),
                y: at.y.clamp(work.top, (work.bottom - height).max(work.top)),
            })
            .min_by_key(|at| {
                let w = (anchor.right.min(at.x + width) - anchor.left.max(at.x)).max(0);
                let h = (anchor.bottom.min(at.y + height) - anchor.top.max(at.y)).max(0);
                i64::from(w) * i64::from(h)
            })
            .unwrap();
        Self {
            origin,
            width,
            height,
            columns,
            rows,
            pad,
            gap,
            header,
            footer,
            card_width,
            card_height,
        }
    }
    fn capacity(self) -> usize {
        self.columns * self.rows
    }
    fn card(self, slot: usize) -> RECT {
        let left = self.pad + (slot % self.columns) as i32 * (self.card_width + self.gap);
        let top =
            self.header + self.pad + (slot / self.columns) as i32 * (self.card_height + self.gap);
        RECT {
            left,
            top,
            right: left + self.card_width,
            bottom: top + self.card_height,
        }
    }
    fn hit(self, point: POINT, first: usize, count: usize) -> Option<usize> {
        (0..self.capacity().min(count.saturating_sub(first)))
            .find(|slot| contains(self.card(*slot), point))
            .map(|slot| first + slot)
    }
}

struct Popup {
    hwnd: HWND,
    layout: Layout,
    entries: Vec<Entry>,
    thumbnails: Vec<Option<Thumbnail>>,
    selected: usize,
    chosen: Option<usize>,
    closed: bool,
    korean: bool,
    font: HFONT,
    focus: ForegroundRestore,
}
impl Drop for Popup {
    fn drop(&mut self) {
        // Clear userdata before APIs that can synchronously reenter the window procedure.
        unsafe {
            if !self.hwnd.is_invalid() {
                SetWindowLongPtrW(self.hwnd, GWLP_USERDATA, 0);
                let _ = KillTimer(self.hwnd, TIMER);
                if GetCapture() == self.hwnd {
                    let _ = ReleaseCapture();
                }
            }
            self.thumbnails.clear(); // Unregister while the destination still exists.
            if IsWindow(self.hwnd).as_bool() {
                let _ = DestroyWindow(self.hwnd);
            }
            if !self.font.is_invalid() {
                let _ = DeleteObject(self.font);
            }
        }
    }
}

/// Physical screen-coordinate anchor/work area, logical-to-physical scale, matched window snapshot.
/// `None` means dismissal; do not launch or cycle on cancellation. Caller activates after return.
pub unsafe fn show(
    owner: HWND,
    anchor: RECT,
    work_area: RECT,
    dpi_scale: f32,
    windows: &[HWND],
    korean: bool,
) -> Result<Option<HWND>> {
    show_impl(owner, anchor, work_area, dpi_scale, windows, korean, false)
}

#[allow(clippy::too_many_arguments)] // Public snapshot API plus the hidden native lifecycle test mode.
unsafe fn show_impl(
    owner: HWND,
    anchor: RECT,
    work_area: RECT,
    dpi_scale: f32,
    windows: &[HWND],
    korean: bool,
    hidden_smoke: bool,
) -> Result<Option<HWND>> {
    let focus = ForegroundRestore::new(owner, hidden_smoke);
    let mut entries = Vec::new();
    for &hwnd in windows {
        if hwnd == owner || entries.iter().any(|entry: &Entry| entry.hwnd == hwnd) {
            continue;
        }
        let mut process = 0;
        if !IsWindow(hwnd).as_bool()
            || !IsWindowVisible(hwnd).as_bool()
            || GetWindowThreadProcessId(hwnd, Some(&mut process)) == 0
        {
            continue;
        }
        entries.push(Entry {
            hwnd,
            process,
            title: window_title(hwnd, korean),
        });
    }
    if entries.is_empty() && !hidden_smoke {
        return Ok(None);
    }
    if work_area.right <= work_area.left || work_area.bottom <= work_area.top {
        return Err(Error::new(E_INVALIDARG, "invalid preview work area"));
    }
    let instance = GetModuleHandleW(None)?;
    let class = w!("AegisDock.WindowPreview.v1");
    let wc = WNDCLASSW {
        lpfnWndProc: Some(wndproc),
        hInstance: instance.into(),
        lpszClassName: class,
        hCursor: LoadCursorW(None, IDC_ARROW)?,
        style: CS_DROPSHADOW,
        ..Default::default()
    };
    if RegisterClassW(&wc) == 0 && GetLastError() != ERROR_CLASS_ALREADY_EXISTS {
        return Err(Error::from_win32());
    }
    let layout = Layout::new(anchor, work_area, dpi_scale, entries.len());
    let scale = if dpi_scale.is_finite() {
        dpi_scale.clamp(0.5, 8.0)
    } else {
        1.0
    };
    let mut popup = Box::new(Popup {
        hwnd: HWND::default(),
        layout,
        entries,
        thumbnails: Vec::new(),
        selected: 0,
        chosen: None,
        closed: false,
        korean,
        font: CreateFontW(
            -(13.0 * scale).round() as i32,
            0,
            0,
            0,
            400,
            0,
            0,
            0,
            DEFAULT_CHARSET.0 as u32,
            0,
            0,
            CLEARTYPE_QUALITY.0 as u32,
            0,
            w!("Segoe UI"),
        ),
        focus,
    });
    // Deliberately no WS_EX_LAYERED: DWM draws live thumbnails into this top-level surface.
    let hwnd = CreateWindowExW(
        WS_EX_TOOLWINDOW | WS_EX_TOPMOST,
        class,
        if korean {
            w!("창 선택 — AegisDock")
        } else {
            w!("Choose window — AegisDock")
        },
        WS_POPUP,
        layout.origin.x,
        layout.origin.y,
        layout.width,
        layout.height,
        owner,
        None,
        instance,
        Some((&mut *popup as *mut Popup).cast()),
    )?;
    popup.hwnd = hwnd;
    popup.focus.popup = hwnd;
    let corner = DWMWCP_ROUND;
    let _ = DwmSetWindowAttribute(
        hwnd,
        DWMWA_WINDOW_CORNER_PREFERENCE,
        (&corner as *const DWM_WINDOW_CORNER_PREFERENCE).cast(),
        std::mem::size_of_val(&corner) as u32,
    );
    popup.update_thumbnails();
    if hidden_smoke {
        // Exercise creation, painting and cleanup without showing/activating/capturing anything.
        let _ = InvalidateRect(hwnd, None, false);
        let _ = UpdateWindow(hwnd);
        PostMessageW(hwnd, WM_CLOSE, WPARAM(0), LPARAM(0))?;
    } else {
        popup.focus.armed = true;
        let _ = ShowWindow(hwnd, SW_SHOWNORMAL);
        if !SetForegroundWindow(hwnd).as_bool() {
            return Ok(None); // Never leave an unkeyboardable popup taking mouse capture.
        }
        let _ = SetFocus(hwnd);
        SetCapture(hwnd);
        SetTimer(hwnd, TIMER, 350, None);
    }
    let mut message = MSG::default();
    loop {
        // The window procedure updates this state during DispatchMessage.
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
    let chosen = popup
        .chosen
        .and_then(|index| popup.entries.get(index))
        .filter(|entry| entry.valid())
        .map(|entry| entry.hwnd);
    if chosen.is_some() {
        // The caller activates the selected HWND; never flash the previous app in between.
        popup.focus.armed = false;
    }
    drop(popup); // DWM handles and destination are gone before the caller can activate the source.
    Ok(chosen)
}

impl Popup {
    fn first(&self) -> usize {
        self.selected / self.layout.capacity() * self.layout.capacity()
    }
    fn text(&self, en: &'static str, ko: &'static str) -> &'static str {
        if self.korean {
            ko
        } else {
            en
        }
    }
    unsafe fn update_thumbnails(&mut self) {
        self.thumbnails.clear();
        let first = self.first();
        let count = self
            .layout
            .capacity()
            .min(self.entries.len().saturating_sub(first));
        self.thumbnails.resize_with(count, || None);
        self.refresh_thumbnails();
    }
    unsafe fn refresh_thumbnails(&mut self) {
        let first = self.first();
        for slot in 0..self.thumbnails.len() {
            let index = first + slot;
            let entry = &self.entries[index];
            let thumbnail = if !entry.valid() || IsIconic(entry.hwnd).as_bool() {
                None
            } else {
                self.thumbnails[slot]
                    .take()
                    .or_else(|| {
                        DwmRegisterThumbnail(self.hwnd, entry.hwnd)
                            .ok()
                            .map(Thumbnail)
                    })
                    .and_then(|thumbnail| {
                        let size = DwmQueryThumbnailSourceSize(thumbnail.0).ok()?;
                        let dest = fit(size.cx, size.cy, self.image_rect(slot))?;
                        let props = DWM_THUMBNAIL_PROPERTIES {
                            dwFlags: DWM_TNP_RECTDESTINATION
                                | DWM_TNP_VISIBLE
                                | DWM_TNP_OPACITY
                                | DWM_TNP_SOURCECLIENTAREAONLY,
                            rcDestination: dest,
                            fVisible: BOOL(1),
                            opacity: 255,
                            fSourceClientAreaOnly: BOOL(0),
                            ..Default::default()
                        };
                        DwmUpdateThumbnailProperties(thumbnail.0, &props).ok()?;
                        Some(thumbnail)
                    })
            };
            self.thumbnails[slot] = thumbnail;
            if self.entries[index].valid() {
                self.entries[index].title = window_title(self.entries[index].hwnd, self.korean);
            }
        }
        let _ = InvalidateRect(self.hwnd, None, false);
    }
    fn image_rect(&self, slot: usize) -> RECT {
        let card = self.layout.card(slot);
        let inset = (self.layout.pad / 2).max(1);
        let title = (self.layout.header * 3 / 4).min(self.layout.card_height / 3);
        RECT {
            left: card.left + inset,
            top: card.top + title + inset,
            right: (card.right - inset).max(card.left + inset + 1),
            bottom: (card.bottom - inset).max(card.top + title + inset + 1),
        }
    }
    unsafe fn select(&mut self, index: usize) {
        if index >= self.entries.len() || index == self.selected {
            return;
        }
        let old_page = self.first();
        self.selected = index;
        if old_page != self.first() {
            self.update_thumbnails();
        }
        let _ = InvalidateRect(self.hwnd, None, false);
    }
    unsafe fn navigate(&mut self, offset: isize) {
        if let Some(next) = next_index(self.selected, offset, self.entries.len()) {
            self.select(next);
        }
    }
    unsafe fn choose(&mut self) {
        if self
            .entries
            .get(self.selected)
            .is_some_and(|entry| entry.valid())
        {
            self.chosen = Some(self.selected);
        }
        self.closed = true;
    }
    unsafe fn clicked(&mut self, point: POINT) {
        if let Some(index) = self.layout.hit(point, self.first(), self.entries.len()) {
            self.select(index);
            self.choose();
        } else if point.y >= self.layout.height - self.layout.footer
            && point.x >= 0
            && point.x < self.layout.width
            && point.y < self.layout.height
        {
            let direction = if point.x < self.layout.width / 2 {
                -1
            } else {
                1
            };
            self.navigate(direction * self.layout.capacity() as isize);
        } else if !contains(
            RECT {
                left: 0,
                top: 0,
                right: self.layout.width,
                bottom: self.layout.height,
            },
            point,
        ) {
            self.closed = true;
        }
    }
    unsafe fn paint(&self) {
        let mut ps = PAINTSTRUCT::default();
        let dc = BeginPaint(self.hwnd, &mut ps);
        if dc.is_invalid() {
            return;
        }
        let old_font = if self.font.is_invalid() {
            None
        } else {
            Some(SelectObject(dc, self.font))
        };
        SetBkMode(dc, TRANSPARENT);
        fill(
            dc,
            RECT {
                left: 0,
                top: 0,
                right: self.layout.width,
                bottom: self.layout.height,
            },
            COLORREF(0x00fcf9f7),
        );
        SetTextColor(dc, COLORREF(0x003a302b));
        let first = self.first();
        let title = format!(
            "{}  {}–{} / {}",
            self.text("Choose window", "창 선택"),
            if self.entries.is_empty() {
                0
            } else {
                first + 1
            },
            (first + self.layout.capacity()).min(self.entries.len()),
            self.entries.len()
        );
        draw_text(
            dc,
            &title,
            RECT {
                left: self.layout.pad,
                top: 0,
                right: self.layout.width - self.layout.pad,
                bottom: self.layout.header,
            },
        );
        for index in first..(first + self.layout.capacity()).min(self.entries.len()) {
            let slot = index - first;
            let card = self.layout.card(slot);
            fill(
                dc,
                card,
                if index == self.selected {
                    COLORREF(0x00f7e8d6)
                } else {
                    COLORREF(0x00ffffff)
                },
            );
            if index == self.selected {
                let brush = CreateSolidBrush(COLORREF(0x00ad712d));
                FrameRect(dc, &card, brush);
                let _ = DeleteObject(brush);
            }
            let image = self.image_rect(slot);
            draw_text(
                dc,
                &self.entries[index].title,
                RECT {
                    left: image.left,
                    top: card.top,
                    right: image.right,
                    bottom: image.top,
                },
            );
            if !self.thumbnails.get(slot).is_some_and(Option::is_some) {
                let entry = &self.entries[index];
                let status = if !entry.valid() {
                    self.text("Window closed", "닫힌 창")
                } else if IsIconic(entry.hwnd).as_bool() {
                    self.text("Minimized", "최소화됨")
                } else {
                    self.text("Preview unavailable", "미리보기를 표시할 수 없음")
                };
                SetTextColor(dc, COLORREF(0x00756960));
                draw_text(dc, status, image);
                SetTextColor(dc, COLORREF(0x003a302b));
            }
        }
        let footer = if self.entries.len() > self.layout.capacity() {
            self.text(
                "‹ Previous     ·     Next ›     |     Esc: cancel",
                "‹ 이전     ·     다음 ›     |     Esc: 취소",
            )
        } else {
            self.text(
                "Arrows: select   ·   Enter: open   ·   Esc: cancel",
                "방향키: 선택   ·   Enter: 열기   ·   Esc: 취소",
            )
        };
        draw_text(
            dc,
            footer,
            RECT {
                left: self.layout.pad,
                top: self.layout.height - self.layout.footer,
                right: self.layout.width - self.layout.pad,
                bottom: self.layout.height,
            },
        );
        if let Some(font) = old_font {
            SelectObject(dc, font);
        }
        let _ = EndPaint(self.hwnd, &ps);
    }
}

unsafe fn fill(dc: HDC, rect: RECT, color: COLORREF) {
    let brush = CreateSolidBrush(color);
    FillRect(dc, &rect, brush);
    let _ = DeleteObject(brush);
}
unsafe fn draw_text(dc: HDC, text: &str, mut rect: RECT) {
    let mut text: Vec<u16> = text.encode_utf16().collect();
    DrawTextW(
        dc,
        &mut text,
        &mut rect,
        DT_SINGLELINE | DT_VCENTER | DT_END_ELLIPSIS | DT_NOPREFIX,
    );
}
unsafe fn window_title(hwnd: HWND, korean: bool) -> String {
    let mut title = [0u16; 512];
    let length = GetWindowTextW(hwnd, &mut title).max(0) as usize;
    if length == 0 {
        if korean {
            "제목 없는 창"
        } else {
            "Untitled window"
        }
        .into()
    } else {
        String::from_utf16_lossy(&title[..length])
    }
}
fn fit(width: i32, height: i32, bounds: RECT) -> Option<RECT> {
    if width <= 0 || height <= 0 || bounds.right <= bounds.left || bounds.bottom <= bounds.top {
        return None;
    }
    let factor = ((bounds.right - bounds.left) as f64 / width as f64)
        .min((bounds.bottom - bounds.top) as f64 / height as f64);
    let w = (width as f64 * factor).floor().max(1.0) as i32;
    let h = (height as f64 * factor).floor().max(1.0) as i32;
    let left = bounds.left + (bounds.right - bounds.left - w) / 2;
    let top = bounds.top + (bounds.bottom - bounds.top - h) / 2;
    Some(RECT {
        left,
        top,
        right: left + w,
        bottom: top + h,
    })
}
fn next_index(selected: usize, offset: isize, count: usize) -> Option<usize> {
    (count > 0).then(|| selected.saturating_add_signed(offset).min(count - 1))
}
fn contains(rect: RECT, point: POINT) -> bool {
    point.x >= rect.left && point.x < rect.right && point.y >= rect.top && point.y < rect.bottom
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
    if msg == WM_NCDESTROY {
        (*pointer).closed = true;
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
        return DefWindowProcW(hwnd, msg, wp, lp);
    }
    if msg == WM_ERASEBKGND {
        return LRESULT(1);
    }
    let popup = &mut *pointer;
    if popup.closed {
        return DefWindowProcW(hwnd, msg, wp, lp);
    }
    match msg {
        WM_PAINT => popup.paint(),
        WM_MOUSEMOVE => {
            if let Some(index) = popup
                .layout
                .hit(point(lp), popup.first(), popup.entries.len())
            {
                popup.select(index);
            }
        }
        WM_LBUTTONUP => popup.clicked(point(lp)),
        WM_LBUTTONDOWN | WM_RBUTTONDOWN | WM_MBUTTONDOWN => {
            if !contains(
                RECT {
                    left: 0,
                    top: 0,
                    right: popup.layout.width,
                    bottom: popup.layout.height,
                },
                point(lp),
            ) {
                popup.closed = true;
            }
        }
        WM_MOUSEWHEEL => {
            let delta = (wp.0 >> 16) as i16;
            if delta != 0 {
                popup.navigate(-(delta.signum() as isize) * popup.layout.capacity() as isize);
            }
        }
        WM_KEYDOWN => match wp.0 as u16 {
            key if key == VK_ESCAPE.0 => popup.closed = true,
            key if key == VK_RETURN.0 || key == VK_SPACE.0 => popup.choose(),
            key if key == VK_LEFT.0 => popup.navigate(-1),
            key if key == VK_RIGHT.0 => popup.navigate(1),
            key if key == VK_TAB.0 => popup.navigate(if GetKeyState(VK_SHIFT.0 as i32) < 0 {
                -1
            } else {
                1
            }),
            key if key == VK_UP.0 => popup.navigate(-(popup.layout.columns as isize)),
            key if key == VK_DOWN.0 => popup.navigate(popup.layout.columns as isize),
            key if key == VK_PRIOR.0 => popup.navigate(-(popup.layout.capacity() as isize)),
            key if key == VK_NEXT.0 => popup.navigate(popup.layout.capacity() as isize),
            key if key == VK_HOME.0 => popup.select(0),
            key if key == VK_END.0 => popup.select(popup.entries.len().saturating_sub(1)),
            _ => {}
        },
        WM_TIMER if wp.0 == TIMER => {
            if popup.entries.iter().all(|entry| !entry.valid()) {
                popup.closed = true;
            } else {
                popup.refresh_thumbnails();
            }
        }
        WM_ACTIVATE if wp.0 as u16 == WA_INACTIVE as u16 => popup.closed = true,
        WM_KILLFOCUS | WM_CAPTURECHANGED | WM_CLOSE | WM_DISPLAYCHANGE | WM_DPICHANGED => {
            popup.closed = true;
        }
        _ => return DefWindowProcW(hwnd, msg, wp, lp),
    }
    LRESULT(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn cancelled_focus_restores_only_from_popup_owner_or_empty_foreground() {
        let mut tokens = [0u8; 4];
        let [previous, owner, popup, external] =
            std::array::from_fn(|i| HWND(tokens.as_mut_ptr().wrapping_add(i).cast()));
        for current in [popup, owner, HWND::default()] {
            assert!(should_restore_foreground(
                previous, current, owner, popup, true, true
            ));
        }
        // Alt+Tab/outside-app activation must win over cancellation cleanup.
        assert!(!should_restore_foreground(
            previous, external, owner, popup, true, true
        ));
        assert!(!should_restore_foreground(
            previous, previous, owner, popup, true, true
        ));
        // A selected window, stale previous HWND/PID or absent original foreground never restores.
        assert!(!should_restore_foreground(
            previous, popup, owner, popup, true, false
        ));
        assert!(!should_restore_foreground(
            previous, popup, owner, popup, false, true
        ));
        assert!(!should_restore_foreground(
            HWND::default(),
            popup,
            owner,
            popup,
            true,
            true
        ));
    }
    #[test]
    fn bounded_pages_and_negative_monitor_coordinates_at_multiple_scales() {
        let work = RECT {
            left: -1920,
            top: -200,
            right: 0,
            bottom: 880,
        };
        for scale in [1.0, 1.25, 2.0, 3.0, f32::NAN] {
            let anchor = RECT {
                left: -1100,
                top: 810,
                right: -1040,
                bottom: 870,
            };
            let layout = Layout::new(anchor, work, scale, 73);
            assert!((1..=6).contains(&layout.capacity()));
            assert!(layout.origin.x >= work.left && layout.origin.y >= work.top);
            assert!(layout.origin.x + layout.width <= work.right);
            assert!(layout.origin.y + layout.height <= work.bottom);
            let card = layout.card(0);
            assert_eq!(
                layout.hit(
                    POINT {
                        x: card.left,
                        y: card.top
                    },
                    6,
                    73
                ),
                Some(6)
            );
            assert_eq!(layout.hit(POINT { x: -1, y: -1 }, 6, 73), None);
        }
    }
    #[test]
    fn keyboard_pages_clamp_and_reach_every_window_without_empty_page() {
        assert_eq!(next_index(0, -6, 19), Some(0));
        assert_eq!(next_index(18, 6, 19), Some(18));
        assert_eq!(next_index(0, 1, 0), None);
        let mut selected = 0;
        let mut visited = vec![selected];
        for _ in 1..19 {
            selected = next_index(selected, 1, 19).unwrap();
            visited.push(selected);
        }
        assert_eq!(visited, (0..19).collect::<Vec<_>>());
    }
    #[test]
    fn image_fit_preserves_aspect_and_rejects_invalid_sources() {
        let bounds = RECT {
            left: 10,
            top: 20,
            right: 210,
            bottom: 120,
        };
        let image = fit(400, 400, bounds).unwrap();
        assert_eq!(
            (image.left, image.top, image.right, image.bottom),
            (60, 20, 160, 120)
        );
        assert!(fit(0, 100, bounds).is_none());
        assert!(fit(100, -1, bounds).is_none());
    }
    #[test]
    fn hidden_dwm_relationship_is_unregistered_before_destination_destruction() {
        struct HiddenWindow(HWND);
        impl Drop for HiddenWindow {
            fn drop(&mut self) {
                unsafe {
                    let _ = DestroyWindow(self.0);
                }
            }
        }
        unsafe {
            let instance = GetModuleHandleW(None).unwrap();
            let create = || {
                HiddenWindow(
                    CreateWindowExW(
                        WS_EX_TOOLWINDOW,
                        w!("STATIC"),
                        w!("JHJ hidden thumbnail test"),
                        WS_POPUP,
                        0,
                        0,
                        240,
                        180,
                        None,
                        None,
                        instance,
                        None,
                    )
                    .unwrap(),
                )
            };
            let source = create();
            let destination = create();
            let thumbnail = Thumbnail(DwmRegisterThumbnail(destination.0, source.0).unwrap());
            let handle = thumbnail.0;
            let props = DWM_THUMBNAIL_PROPERTIES {
                dwFlags: DWM_TNP_RECTDESTINATION | DWM_TNP_VISIBLE | DWM_TNP_OPACITY,
                rcDestination: RECT {
                    left: 0,
                    top: 0,
                    right: 120,
                    bottom: 90,
                },
                fVisible: BOOL(1),
                opacity: 255,
                ..Default::default()
            };
            DwmUpdateThumbnailProperties(handle, &props).unwrap();
            assert!(DwmQueryThumbnailSourceSize(handle).is_ok());
            drop(thumbnail);
            assert!(DwmQueryThumbnailSourceSize(handle).is_err());
            assert!(IsWindow(destination.0).as_bool());
            assert!(!IsWindowVisible(destination.0).as_bool());
            assert!(!IsWindowVisible(source.0).as_bool());
        }
    }
    #[test]
    fn hidden_destination_creates_paints_closes_without_focus_or_input() {
        unsafe {
            let before = GetForegroundWindow();
            let result = show_impl(
                HWND::default(),
                RECT {
                    left: 300,
                    top: 300,
                    right: 340,
                    bottom: 340,
                },
                RECT {
                    left: 0,
                    top: 0,
                    right: 1000,
                    bottom: 700,
                },
                1.25,
                &[],
                true,
                true,
            )
            .unwrap();
            assert!(result.is_none());
            assert_eq!(GetForegroundWindow(), before);
        }
    }
}
