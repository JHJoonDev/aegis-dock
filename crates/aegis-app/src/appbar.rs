//! Shell-negotiated work-area reservation, independent of the rendered dock window.
//! All coordinates are physical pixels. Construct, update and drop on the UI thread.
use aegis_core::config::Edge;
use std::{cell::Cell, rc::Rc, sync::OnceLock};
use windows::{
    core::{w, Error, Result},
    Win32::{
        Foundation::*,
        Graphics::Gdi::{GetMonitorInfoW, MonitorFromPoint, MONITORINFO, MONITOR_DEFAULTTONULL},
        System::LibraryLoader::GetModuleHandleW,
        UI::{Shell::*, WindowsAndMessaging::*},
    },
};

/// A full selected-monitor edge strip; `monitor` must be rcMonitor, never rcWork.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Request {
    pub monitor: RECT,
    pub edge: Edge,
    /// Stable resting dock depth plus edge offset, excluding zoom/labels/bitmap margins.
    pub thickness: i32,
}

impl Request {
    fn validated(mut self) -> Result<Self> {
        let width = i64::from(self.monitor.right) - i64::from(self.monitor.left);
        let height = i64::from(self.monitor.bottom) - i64::from(self.monitor.top);
        if !(1..=i32::MAX as i64).contains(&width)
            || !(1..=i32::MAX as i64).contains(&height)
            || self.thickness <= 0
        {
            return Err(Error::new(
                E_INVALIDARG,
                "invalid appbar monitor or thickness",
            ));
        }
        let cross = if matches!(self.edge, Edge::Top | Edge::Bottom) {
            height
        } else {
            width
        };
        self.thickness = self.thickness.min(cross as i32);
        Ok(self)
    }

    fn same_location(self, other: Self) -> bool {
        self.monitor == other.monitor && self.edge == other.edge
    }

    /// Restore thickness after QUERYPOS, whose rectangle subtraction may shrink it.
    fn fit(self, mut rect: RECT) -> Result<RECT> {
        let m = self.monitor;
        rect.left = rect.left.clamp(m.left, m.right);
        rect.right = rect.right.clamp(m.left, m.right);
        rect.top = rect.top.clamp(m.top, m.bottom);
        rect.bottom = rect.bottom.clamp(m.top, m.bottom);
        match self.edge {
            Edge::Left => rect.right = rect.left.saturating_add(self.thickness).min(m.right),
            Edge::Right => rect.left = rect.right.saturating_sub(self.thickness).max(m.left),
            Edge::Top => rect.bottom = rect.top.saturating_add(self.thickness).min(m.bottom),
            Edge::Bottom => rect.top = rect.bottom.saturating_sub(self.thickness).max(m.top),
        }
        if rect.left >= rect.right || rect.top >= rect.bottom {
            return Err(Error::new(E_FAIL, "no appbar space on selected monitor"));
        }
        Ok(rect)
    }

    fn shell_edge(self) -> u32 {
        match self.edge {
            Edge::Left => ABE_LEFT,
            Edge::Top => ABE_TOP,
            Edge::Right => ABE_RIGHT,
            Edge::Bottom => ABE_BOTTOM,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reservation {
    pub rect: RECT,
    pub monitor: RECT,
    pub edge: Edge,
    /// Work area AFTER reservation; placement_monitor restores our edge only.
    pub work_area: RECT,
}
impl Reservation {
    /// Placement bounds include our own strip but exclude the taskbar beyond it.
    /// Use for BOTH dock positioning and quantized rendering, not rcWork (double inset).
    pub fn placement_monitor(self) -> RECT {
        match self.edge {
            Edge::Left => RECT {
                left: self.rect.left,
                top: self.rect.top.max(self.work_area.top),
                bottom: self.rect.bottom.min(self.work_area.bottom),
                ..self.work_area
            },
            Edge::Right => RECT {
                right: self.rect.right,
                top: self.rect.top.max(self.work_area.top),
                bottom: self.rect.bottom.min(self.work_area.bottom),
                ..self.work_area
            },
            Edge::Top => RECT {
                top: self.rect.top,
                left: self.rect.left.max(self.work_area.left),
                right: self.rect.right.min(self.work_area.right),
                ..self.work_area
            },
            Edge::Bottom => RECT {
                bottom: self.rect.bottom,
                left: self.rect.left.max(self.work_area.left),
                right: self.rect.right.min(self.work_area.right),
                ..self.work_area
            },
        }
    }
}

/// Inputs are physical pixels, including scaled skin outside margins. No hover values.
pub fn rest_thickness(
    icon_px: f32,
    padding_px: f32,
    outside_before_px: f32,
    outside_after_px: f32,
    edge_offset_px: f32,
) -> i32 {
    [
        icon_px,
        padding_px,
        padding_px,
        outside_before_px,
        outside_after_px,
        edge_offset_px,
    ]
    .into_iter()
    .map(|n| {
        if n.is_finite() {
            n.max(0.0) as f64
        } else {
            0.0
        }
    })
    .sum::<f64>()
    .ceil()
    .clamp(0.0, i32::MAX as f64) as i32
}

#[derive(Debug, PartialEq, Eq)]
enum Action {
    Release,
    Register,
    Position,
    Unchanged,
}

fn action(
    current: Option<Request>,
    next: Option<Request>,
    registered: bool,
    dirty: bool,
) -> Action {
    match next {
        None => Action::Release,
        Some(next) if !registered || current.is_none_or(|old| !old.same_location(next)) => {
            Action::Register
        }
        Some(next) if dirty || current != Some(next) => Action::Position,
        Some(_) => Action::Unchanged,
    }
}

fn covers_monitor(window: RECT, monitor: RECT, borderless: bool) -> bool {
    borderless
        && window.left <= monitor.left
        && window.top <= monitor.top
        && window.right >= monitor.right
        && window.bottom >= monitor.bottom
}

struct Context {
    owner: HWND,
    registered: Cell<bool>,
    dirty: Cell<bool>,
    pending: Cell<bool>,
    fullscreen: Cell<bool>,
    mutating: Cell<bool>,
}
impl Context {
    unsafe fn notify(&self) {
        if !self.owner.0.is_null()
            && !self.pending.replace(true)
            && PostMessageW(self.owner, notification_message(), WPARAM(0), LPARAM(0)).is_err()
        {
            self.pending.set(false);
        }
    }
}
struct Mutation(Rc<Context>);
impl Mutation {
    fn new(context: &Rc<Context>) -> Self {
        context.mutating.set(true);
        Self(context.clone())
    }
}
impl Drop for Mutation {
    fn drop(&mut self) {
        self.0.mutating.set(false);
    }
}

/// Owner receives this registered message; call handle_notification then reposition/reapply Z-order.
pub fn notification_message() -> u32 {
    static MESSAGE: OnceLock<u32> = OnceLock::new();
    *MESSAGE.get_or_init(|| unsafe { RegisterWindowMessageW(w!("AegisDock.AppBar.Notify.v1")) })
}
fn callback_message() -> u32 {
    static MESSAGE: OnceLock<u32> = OnceLock::new();
    *MESSAGE.get_or_init(|| unsafe { RegisterWindowMessageW(w!("AegisDock.AppBar.Shell.v1")) })
}
fn taskbar_created_message() -> u32 {
    static MESSAGE: OnceLock<u32> = OnceLock::new();
    *MESSAGE.get_or_init(|| unsafe { RegisterWindowMessageW(w!("TaskbarCreated")) })
}

/// Rc intentionally makes the guard !Send/!Sync. Shell callbacks only touch interior-mutable state.
pub struct AppBar {
    hwnd: HWND,
    context: Rc<Context>,
    request: Option<Request>,
    area: Option<Reservation>,
}
impl AppBar {
    /// Does not register/reserve until sync(Some(...)). owner may be null for explicit smoke tests.
    pub unsafe fn new(owner: HWND) -> Result<Self> {
        if notification_message() == 0 || callback_message() == 0 || taskbar_created_message() == 0
        {
            return Err(Error::from_win32());
        }
        let instance = GetModuleHandleW(None)?;
        let class = w!("AegisDock.AppBar.Reservation.v1");
        if RegisterClassW(&WNDCLASSW {
            lpfnWndProc: Some(reservation_proc),
            hInstance: instance.into(),
            lpszClassName: class,
            ..Default::default()
        }) == 0
            && GetLastError() != ERROR_CLASS_ALREADY_EXISTS
        {
            return Err(Error::from_win32());
        }
        let context = Rc::new(Context {
            owner,
            registered: Cell::new(false),
            dirty: Cell::new(true),
            pending: Cell::new(false),
            fullscreen: Cell::new(false),
            mutating: Cell::new(false),
        });
        let hwnd = CreateWindowExW(
            WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE | WS_EX_TRANSPARENT | WS_EX_LAYERED,
            class,
            w!(""),
            WS_POPUP,
            0,
            0,
            1,
            1,
            None,
            None,
            instance,
            Some(Rc::as_ptr(&context).cast()),
        )?;
        let guard = Self {
            hwnd,
            context,
            request: None,
            area: None,
        };
        // Visually invisible and hit-test transparent, while still a real top-level Shell appbar.
        SetLayeredWindowAttributes(hwnd, COLORREF(0), 0, LWA_ALPHA)?;
        Ok(guard)
    }

    /// Caller policy: reserve_space && !autohide && !manual_hidden. None releases immediately.
    pub unsafe fn sync(&mut self, request: Option<Request>) -> Result<Option<Reservation>> {
        let request = match request.map(Request::validated).transpose() {
            Ok(request) => request,
            Err(error) => {
                self.release();
                return Err(error);
            }
        };
        let action = action(
            self.request,
            request,
            self.context.registered.get(),
            self.context.dirty.get(),
        );
        if action == Action::Release {
            self.release();
            return Ok(None);
        }
        if action == Action::Unchanged {
            return Ok(self.area);
        }
        if action == Action::Register {
            self.unregister();
        }
        self.request = request;
        let request = request.unwrap();
        if !IsWindow(self.hwnd).as_bool() {
            return Err(Error::new(E_HANDLE, "appbar window destroyed"));
        }
        let mutation = Mutation::new(&self.context);
        let mut data = appbar_data(self.hwnd);
        if !self.context.registered.get() {
            data.uCallbackMessage = callback_message();
            if SHAppBarMessage(ABM_NEW, &mut data) == 0 {
                return Err(Error::new(E_FAIL, "Shell appbar registration failed"));
            }
            self.context.registered.set(true);
        }
        self.context.dirty.set(false);
        let result = (|| -> Result<Reservation> {
            data.uEdge = request.shell_edge();
            data.rc = request.fit(request.monitor)?;
            SHAppBarMessage(ABM_QUERYPOS, &mut data);
            data.rc = request.fit(data.rc)?;
            // Avoid SETPOS -> POSCHANGED -> SETPOS feedback when nothing actually moved.
            if self.area.is_some_and(|area| {
                area.rect == data.rc && area.monitor == request.monitor && area.edge == request.edge
            }) {
                // Another bar may have moved at the OPPOSITE edge. Refresh rcWork too.
                return read_reservation(request, data.rc);
            }
            SHAppBarMessage(ABM_SETPOS, &mut data);
            let rect = data.rc;
            if rect.left < request.monitor.left
                || rect.right > request.monitor.right
                || rect.top < request.monitor.top
                || rect.bottom > request.monitor.bottom
                || rect.left >= rect.right
                || rect.top >= rect.bottom
            {
                return Err(Error::new(
                    E_FAIL,
                    "Shell returned invalid appbar rectangle",
                ));
            }
            SetWindowPos(
                self.hwnd,
                if self.fullscreen() {
                    HWND_BOTTOM
                } else {
                    HWND_NOTOPMOST
                },
                rect.left,
                rect.top,
                rect.right - rect.left,
                rect.bottom - rect.top,
                SWP_NOACTIVATE | SWP_SHOWWINDOW,
            )?;
            SHAppBarMessage(ABM_WINDOWPOSCHANGED, &mut data);
            read_reservation(request, rect)
        })();
        match result {
            Ok(area) => {
                self.area = Some(area);
                Ok(Some(area))
            }
            Err(error) => {
                drop(mutation);
                self.unregister();
                Err(error)
            }
        }
    }

    /// Shell callbacks are coalesced/deferred to the owner's message loop; never recurse in them.
    pub unsafe fn handle_notification(&mut self) -> Result<Option<Reservation>> {
        self.context.pending.set(false);
        self.sync(self.request)
    }

    /// The rendered dock must use HWND_BOTTOM while true, restore configured layering when false.
    pub fn fullscreen(&self) -> bool {
        if self.context.fullscreen.get() {
            return true;
        }
        let Some(request) = self.request else {
            return false;
        };
        // NEW may occur after a fullscreen app was already opened (startup/unhide).
        // Supplement Shell notifications with a conservative borderless foreground check.
        unsafe {
            let foreground = GetForegroundWindow();
            if foreground.0.is_null()
                || foreground == self.hwnd
                || foreground == self.context.owner
                || foreground == GetDesktopWindow()
                || foreground == GetShellWindow()
            {
                return false;
            }
            let mut rect = RECT::default();
            GetWindowRect(foreground, &mut rect).is_ok()
                && covers_monitor(
                    rect,
                    request.monitor,
                    GetWindowLongPtrW(foreground, GWL_STYLE) & WS_CAPTION.0 as isize == 0,
                )
        }
    }

    unsafe fn unregister(&mut self) {
        let _mutation = Mutation::new(&self.context);
        if self.context.registered.replace(false) {
            SHAppBarMessage(ABM_REMOVE, &mut appbar_data(self.hwnd));
        }
        let _ = ShowWindow(self.hwnd, SW_HIDE);
        self.area = None;
    }

    /// Explicitly release before destroying the main dock HWND. Drop is also a fallback.
    pub unsafe fn release(&mut self) {
        self.unregister();
        self.request = None;
        self.context.fullscreen.set(false);
        self.context.dirty.set(false);
    }
}
impl Drop for AppBar {
    fn drop(&mut self) {
        unsafe {
            self.release();
            if IsWindow(self.hwnd).as_bool() {
                let _ = DestroyWindow(self.hwnd);
            }
        }
    }
}
fn appbar_data(hwnd: HWND) -> APPBARDATA {
    APPBARDATA {
        cbSize: std::mem::size_of::<APPBARDATA>() as u32,
        hWnd: hwnd,
        ..Default::default()
    }
}

unsafe fn read_reservation(request: Request, rect: RECT) -> Result<Reservation> {
    let midpoint = POINT {
        x: ((i64::from(request.monitor.left) + i64::from(request.monitor.right)) / 2) as i32,
        y: ((i64::from(request.monitor.top) + i64::from(request.monitor.bottom)) / 2) as i32,
    };
    let monitor = MonitorFromPoint(midpoint, MONITOR_DEFAULTTONULL);
    let mut info = MONITORINFO {
        cbSize: std::mem::size_of::<MONITORINFO>() as u32,
        ..Default::default()
    };
    if monitor.0.is_null()
        || !GetMonitorInfoW(monitor, &mut info).as_bool()
        || info.rcMonitor != request.monitor
    {
        return Err(Error::new(E_HANDLE, "selected appbar monitor changed"));
    }
    Ok(Reservation {
        rect,
        monitor: request.monitor,
        edge: request.edge,
        work_area: info.rcWork,
    })
}

unsafe extern "system" fn reservation_proc(
    hwnd: HWND,
    msg: u32,
    wp: WPARAM,
    lp: LPARAM,
) -> LRESULT {
    if msg == WM_NCCREATE {
        let create = &*(lp.0 as *const CREATESTRUCTW);
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, create.lpCreateParams as isize);
    }
    let context = (GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *const Context).as_ref();
    if let Some(context) = context {
        if msg == callback_message() {
            match wp.0 as u32 {
                ABN_POSCHANGED | ABN_STATECHANGE if !context.mutating.get() => {
                    context.dirty.set(true);
                    context.notify();
                }
                ABN_FULLSCREENAPP => {
                    context.fullscreen.set(lp.0 != 0);
                    if !context.mutating.replace(true) {
                        let _ = SetWindowPos(
                            hwnd,
                            HWND_BOTTOM,
                            0,
                            0,
                            0,
                            0,
                            SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE,
                        );
                        context.mutating.set(false);
                    }
                    context.notify();
                }
                _ => {}
            }
            return LRESULT(0);
        }
        if msg == taskbar_created_message() {
            // Old Explorer's registration is gone. The next sync sends NEW before position.
            context.registered.set(false);
            context.dirty.set(true);
            context.fullscreen.set(false);
            context.notify();
            return LRESULT(0);
        }
        match msg {
            WM_DISPLAYCHANGE | WM_DPICHANGED => {
                context.dirty.set(true);
                context.notify();
            }
            WM_ACTIVATE | WM_WINDOWPOSCHANGED
                if context.registered.get() && !context.mutating.get() =>
            {
                context.mutating.set(true);
                SHAppBarMessage(
                    if msg == WM_ACTIVATE {
                        ABM_ACTIVATE
                    } else {
                        ABM_WINDOWPOSCHANGED
                    },
                    &mut appbar_data(hwnd),
                );
                context.mutating.set(false);
            }
            WM_DESTROY if context.registered.replace(false) => {
                SHAppBarMessage(ABM_REMOVE, &mut appbar_data(hwnd));
            }
            _ => {}
        }
    }
    match msg {
        WM_NCHITTEST => LRESULT(HTTRANSPARENT as isize),
        WM_MOUSEACTIVATE => LRESULT(MA_NOACTIVATE as isize),
        WM_NCDESTROY => {
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
            DefWindowProcW(hwnd, msg, wp, lp)
        }
        _ => DefWindowProcW(hwnd, msg, wp, lp),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn r(left: i32, top: i32, right: i32, bottom: i32) -> RECT {
        RECT {
            left,
            top,
            right,
            bottom,
        }
    }
    fn request(edge: Edge) -> Request {
        Request {
            monitor: r(-1920, -100, 0, 980),
            edge,
            thickness: 80,
        }
    }

    #[test]
    fn all_edges_use_full_selected_monitor_and_physical_thickness() {
        for (edge, expected) in [
            (Edge::Left, r(-1920, -100, -1840, 980)),
            (Edge::Right, r(-80, -100, 0, 980)),
            (Edge::Top, r(-1920, -100, 0, -20)),
            (Edge::Bottom, r(-1920, 900, 0, 980)),
        ] {
            let q = request(edge).validated().unwrap();
            assert_eq!(q.fit(q.monitor).unwrap(), expected);
        }
    }

    #[test]
    fn taskbar_negotiation_restores_size_without_double_insetting_placement() {
        let q = request(Edge::Bottom);
        let rect = q.fit(r(-1920, 880, 0, 940)).unwrap();
        assert_eq!(rect, r(-1920, 860, 0, 940));
        let area = Reservation {
            rect,
            monitor: q.monitor,
            edge: q.edge,
            work_area: r(-1920, -100, 0, 860),
        };
        assert_eq!(area.placement_monitor(), r(-1920, -100, 0, 940));
        // rcWork.bottom would be 860 after reserving; using it as the dock anchor is wrong.
        assert_ne!(area.placement_monitor().bottom, rect.top);
        assert_eq!(q.fit(r(-1850, 900, 0, 940)).unwrap().left, -1850);
    }

    #[test]
    fn other_edges_anchor_to_negotiated_outer_boundary() {
        for (edge, rect, expected) in [
            (Edge::Top, r(-1920, -60, 0, 20), r(-1920, -60, 0, 980)),
            (
                Edge::Left,
                r(-1880, -100, -1800, 980),
                r(-1880, -100, 0, 980),
            ),
            (
                Edge::Right,
                r(-120, -100, -40, 980),
                r(-1920, -100, -40, 980),
            ),
        ] {
            assert_eq!(
                Reservation {
                    rect,
                    monitor: request(edge).monitor,
                    edge,
                    work_area: request(edge).monitor,
                }
                .placement_monitor(),
                expected
            );
        }
    }

    #[test]
    fn placement_excludes_opposite_taskbar_and_side_bars_but_restores_own_strip() {
        let area = Reservation {
            monitor: request(Edge::Top).monitor,
            rect: r(-1840, -100, 0, -20),
            edge: Edge::Top,
            work_area: r(-1840, -20, 0, 940),
        };
        assert_eq!(area.placement_monitor(), r(-1840, -100, 0, 940));
        let changed = Reservation {
            work_area: r(-1840, -20, 0, 900),
            ..area
        };
        assert_eq!(changed.placement_monitor().bottom, 900);
    }

    #[test]
    fn stable_rest_depth_scales_without_zoom_or_label_room() {
        assert_eq!(rest_thickness(64.0, 6.0, 13.0, 10.0, 39.0), 138);
        assert_eq!(rest_thickness(80.0, 7.5, 16.25, 12.5, 48.75), 173);
        assert_eq!(rest_thickness(f32::NAN, -1.0, 0.0, 0.0, 0.0), 0);
    }

    #[test]
    fn lifecycle_releases_disabled_and_reregisters_location_or_explorer_changes() {
        let q = request(Edge::Bottom);
        assert_eq!(action(None, Some(q), false, false), Action::Register);
        assert_eq!(action(Some(q), Some(q), true, false), Action::Unchanged);
        assert_eq!(action(Some(q), Some(q), true, true), Action::Position);
        assert_eq!(action(Some(q), Some(q), false, true), Action::Register);
        assert_eq!(action(Some(q), None, true, true), Action::Release);
        assert_eq!(
            action(Some(q), Some(request(Edge::Left)), true, false),
            Action::Register
        );
        assert_eq!(
            action(
                Some(q),
                Some(Request {
                    thickness: 120,
                    ..q
                }),
                true,
                false
            ),
            Action::Position
        );
        let moved = Request {
            monitor: r(0, 0, 1920, 1080),
            ..q
        };
        assert_eq!(action(Some(q), Some(moved), true, false), Action::Register);
    }

    #[test]
    fn fullscreen_fallback_requires_borderless_coverage_of_the_selected_monitor() {
        let monitor = request(Edge::Bottom).monitor;
        assert!(covers_monitor(monitor, monitor, true));
        assert!(!covers_monitor(monitor, monitor, false));
        assert!(!covers_monitor(r(0, 0, 1920, 1080), monitor, true));
        assert!(!covers_monitor(r(-1920, -100, 0, 900), monitor, true));
        assert!(covers_monitor(r(-1930, -110, 10, 990), monitor, true));
    }

    #[test]
    fn malformed_and_oversized_geometry_cannot_overflow_monitor_edges() {
        let q = request(Edge::Bottom);
        assert!(Request { thickness: 0, ..q }.validated().is_err());
        assert!(Request {
            monitor: r(10, 10, 0, 0),
            ..q
        }
        .validated()
        .is_err());
        let q = Request {
            thickness: i32::MAX,
            ..q
        }
        .validated()
        .unwrap();
        assert_eq!(q.thickness, 1080);
        assert_eq!(q.fit(q.monitor).unwrap(), q.monitor);
        assert!(request(Edge::Top).fit(r(0, 0, 0, 0)).is_err());
    }

    /// Explicit native smoke only: transient 2px strip, no foreground/input/config changes.
    #[test]
    #[ignore = "temporarily reserves 2 physical pixels; run explicitly on an idle desktop"]
    fn native_reservation_smoke_always_unregisters() {
        use windows::Win32::Graphics::Gdi::*;
        unsafe {
            let monitor = MonitorFromPoint(POINT::default(), MONITOR_DEFAULTTOPRIMARY);
            let mut info = MONITORINFO {
                cbSize: std::mem::size_of::<MONITORINFO>() as u32,
                ..Default::default()
            };
            assert!(GetMonitorInfoW(monitor, &mut info).as_bool());
            let before = info.rcWork;
            let mut bar = AppBar::new(HWND::default()).unwrap();
            let area = bar
                .sync(Some(Request {
                    monitor: info.rcMonitor,
                    edge: Edge::Top,
                    thickness: 2,
                }))
                .unwrap()
                .unwrap();
            assert!(bar.context.registered.get());
            assert_eq!(area.rect.bottom - area.rect.top, 2);
            bar.release();
            assert!(!bar.context.registered.get());
            assert!(bar.sync(None).unwrap().is_none());
            drop(bar);
            assert!(GetMonitorInfoW(monitor, &mut info).as_bool());
            assert_eq!(info.rcWork, before);
        }
    }
}
