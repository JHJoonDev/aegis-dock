//! Drag preview geometry is independent of configuration writes and native input.
use std::collections::HashMap;
use tiny_skia::{Paint, Pixmap, PixmapPaint, Point, Rect, Stroke, Transform};
use windows::{
    core::*,
    Win32::{Foundation::*, System::LibraryLoader::GetModuleHandleW, UI::WindowsAndMessaging::*},
};

#[derive(Debug, PartialEq, Eq)]
pub enum Sample {
    Pending,
    Dragging,
    Released,
}

pub struct Gesture {
    pub id: u64,
    pub moved: bool,
    pub near: bool,
    /// Final index after removing the source item, exactly DockConfig::move_item's contract.
    pub destination: usize,
    pub cursor: Point,
    start: Point,
    grab: Point,
    scale: f32,
    horizontal: bool,
    slots: Vec<(u64, Rect)>,
}
impl Gesture {
    pub fn new(
        id: u64,
        cursor: Point,
        image: Rect,
        slots: Vec<(u64, Rect)>,
        scale: f32,
        horizontal: bool,
    ) -> Self {
        Self {
            id,
            moved: false,
            near: true,
            destination: slots.iter().position(|(item, _)| *item == id).unwrap_or(0),
            cursor,
            start: cursor,
            grab: Point::from_xy(cursor.x - image.x(), cursor.y - image.y()),
            scale,
            horizontal,
            slots,
        }
    }
    pub fn update(&mut self, cursor: Point) {
        self.cursor = cursor;
        self.moved |= (cursor.x - self.start.x).abs() > 6.0 * self.scale
            || (cursor.y - self.start.y).abs() > 6.0 * self.scale;
        let margin = 25.0 * self.scale;
        self.near = self.slots.iter().any(|(_, r)| {
            cursor.x >= r.left() - margin
                && cursor.x <= r.right() + margin
                && cursor.y >= r.top() - margin
                && cursor.y <= r.bottom() + margin
        });
        let axis = if self.horizontal { cursor.x } else { cursor.y };
        self.destination = self
            .slots
            .iter()
            .filter(|(id, r)| {
                *id != self.id
                    && axis
                        >= if self.horizontal {
                            r.x() + r.width() / 2.0
                        } else {
                            r.y() + r.height() / 2.0
                        }
            })
            .count();
    }
    pub fn image_origin(&self) -> Point {
        Point::from_xy(self.cursor.x - self.grab.x, self.cursor.y - self.grab.y)
    }

    /// Timer samples keep background/noactivate drags independent of mouse message delivery.
    pub fn sample(&mut self, cursor: Point, left_down: bool) -> Sample {
        self.update(cursor);
        if !left_down {
            Sample::Released
        } else if self.moved {
            Sample::Dragging
        } else {
            Sample::Pending
        }
    }

    /// The preview and final drop deliberately share the exact same ordering operation.
    pub fn apply_to(&self, config: &mut aegis_core::config::DockConfig) -> bool {
        if !self.moved || config.behavior.lock_items {
            return false;
        }
        if self.near {
            config.move_item(self.id, self.destination)
        } else {
            config.remove_item(self.id)
        }
    }
}

pub struct Drag {
    pub gesture: Gesture,
    image: Pixmap,
    overlay: Option<Overlay>,
}
impl Drag {
    pub fn new(gesture: Gesture, image: Pixmap) -> Self {
        Self {
            gesture,
            image,
            overlay: None,
        }
    }
    /// Render the cursor image without creating a window (also used by native presentation).
    pub fn frame(&self, scale: f32) -> (Pixmap, POINT) {
        let padding = (8.0 * scale).ceil() as u32;
        let mut pix = Pixmap::new(
            self.image.width() + padding * 2,
            self.image.height() + padding * 2,
        )
        .unwrap();
        pix.draw_pixmap(
            padding as i32,
            padding as i32,
            self.image.as_ref(),
            &PixmapPaint {
                opacity: if self.gesture.near { 0.94 } else { 0.58 },
                ..Default::default()
            },
            Transform::identity(),
            None,
        );
        if !self.gesture.near {
            let cx = pix.width() as f32 - padding as f32 - 3.0 * scale;
            let cy = pix.height() as f32 - padding as f32 - 3.0 * scale;
            let radius = 8.0 * scale;
            let mut paint = Paint::default();
            paint.set_color_rgba8(207, 57, 65, 245);
            let circle = tiny_skia::PathBuilder::from_circle(cx, cy, radius).unwrap();
            pix.fill_path(
                &circle,
                &paint,
                tiny_skia::FillRule::Winding,
                Transform::identity(),
                None,
            );
            let mut cross = tiny_skia::PathBuilder::new();
            for sign in [-1.0, 1.0] {
                cross.move_to(cx - 3.0 * scale, cy - sign * 3.0 * scale);
                cross.line_to(cx + 3.0 * scale, cy + sign * 3.0 * scale);
            }
            paint.set_color_rgba8(255, 255, 255, 255);
            pix.stroke_path(
                &cross.finish().unwrap(),
                &paint,
                &Stroke {
                    width: 1.5 * scale,
                    ..Default::default()
                },
                Transform::identity(),
                None,
            );
        }
        let point = self.gesture.image_origin();
        (
            pix,
            POINT {
                x: point.x.round() as i32 - padding as i32,
                y: point.y.round() as i32 - padding as i32,
            },
        )
    }
    pub unsafe fn present(&mut self, owner: HWND, scale: f32) -> Result<()> {
        if !self.gesture.moved {
            return Ok(());
        }
        if self.overlay.is_none() {
            self.overlay = Some(Overlay::new(owner)?);
        }
        let (pix, at) = self.frame(scale);
        let overlay = self.overlay.as_mut().unwrap();
        overlay.surface.present(overlay.hwnd, &pix, at)?;
        let _ = ShowWindow(overlay.hwnd, SW_SHOWNOACTIVATE);
        Ok(())
    }
}

struct Overlay {
    hwnd: HWND,
    surface: crate::graphics::Surface,
}
impl Overlay {
    unsafe fn new(owner: HWND) -> Result<Self> {
        let instance = GetModuleHandleW(None)?;
        let class = w!("AegisDock.DragPreview");
        let wc = WNDCLASSW {
            lpfnWndProc: Some(overlay_proc),
            hInstance: instance.into(),
            lpszClassName: class,
            ..Default::default()
        };
        // The class persists for this process; repeated drags reuse it.
        RegisterClassW(&wc);
        let hwnd = CreateWindowExW(
            WS_EX_LAYERED | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE | WS_EX_TRANSPARENT,
            class,
            w!(""),
            WS_POPUP,
            0,
            0,
            1,
            1,
            owner,
            None,
            instance,
            None,
        )?;
        let _ = SetWindowPos(
            hwnd,
            HWND_TOPMOST,
            0,
            0,
            0,
            0,
            SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE,
        );
        Ok(Self {
            hwnd,
            surface: Default::default(),
        })
    }
}
impl Drop for Overlay {
    fn drop(&mut self) {
        unsafe {
            let _ = DestroyWindow(self.hwnd);
        }
    }
}
unsafe extern "system" fn overlay_proc(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    match msg {
        WM_NCHITTEST => LRESULT(HTTRANSPARENT as isize),
        WM_MOUSEACTIVATE => LRESULT(MA_NOACTIVATE as isize),
        _ => DefWindowProcW(hwnd, msg, wp, lp),
    }
}

pub fn gap(pix: &mut Pixmap, rect: Rect, scale: f32) {
    let mut paint = Paint::default();
    paint.set_color_rgba8(85, 158, 245, 28);
    pix.fill_rect(rect, &paint, Transform::identity(), None);
    paint.set_color_rgba8(85, 158, 245, 210);
    pix.stroke_path(
        &tiny_skia::PathBuilder::from_rect(rect),
        &paint,
        &Stroke {
            width: 1.5 * scale,
            ..Default::default()
        },
        Transform::identity(),
        None,
    );
}

#[derive(Clone, Copy)]
struct Transition {
    from: Rect,
    to: Rect,
    start: u64,
}
impl Transition {
    fn value(self, now: u64) -> Rect {
        let t = (now.saturating_sub(self.start) as f32 / 150.0).clamp(0.0, 1.0);
        if t == 1.0 {
            return self.to;
        }
        let t = t * t * (3.0 - 2.0 * t);
        let mix = |a, b| a + (b - a) * t;
        Rect::from_xywh(
            mix(self.from.x(), self.to.x()),
            mix(self.from.y(), self.to.y()),
            mix(self.from.width(), self.to.width()),
            mix(self.from.height(), self.to.height()),
        )
        .unwrap()
    }
}
#[derive(Default)]
pub struct Reflow {
    positions: HashMap<u64, Transition>,
}
impl Reflow {
    pub fn seed(&mut self, items: impl Iterator<Item = (u64, Rect)>, now: u64) {
        self.positions = items
            .map(|(id, rect)| {
                (
                    id,
                    Transition {
                        from: rect,
                        to: rect,
                        start: now,
                    },
                )
            })
            .collect();
    }
    pub fn clear(&mut self) {
        self.positions.clear();
    }
    pub fn translate(&mut self, dx: f32, dy: f32) {
        let shift =
            |r: Rect| Rect::from_xywh(r.x() + dx, r.y() + dy, r.width(), r.height()).unwrap();
        for p in self.positions.values_mut() {
            p.from = shift(p.from);
            p.to = shift(p.to);
        }
    }
    pub fn active(&self, now: u64) -> bool {
        self.positions
            .values()
            .any(|p| p.from != p.to && now.saturating_sub(p.start) < 150)
    }
    pub fn apply(&mut self, ids: &[u64], targets: &[Rect], now: u64, dragging: bool) -> Vec<Rect> {
        if self.positions.is_empty() {
            return targets.to_vec();
        }
        self.positions.retain(|id, _| ids.contains(id));
        let result = ids
            .iter()
            .zip(targets)
            .map(|(&id, &target)| {
                let p = self.positions.entry(id).or_insert(Transition {
                    from: target,
                    to: target,
                    start: now,
                });
                if p.to != target {
                    *p = Transition {
                        from: p.value(now),
                        to: target,
                        start: now,
                    };
                }
                p.value(now)
            })
            .collect();
        if !dragging && !self.active(now) {
            self.clear();
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn r(x: f32, y: f32, w: f32, h: f32) -> Rect {
        Rect::from_xywh(x, y, w, h).unwrap()
    }
    fn gesture(horizontal: bool, scale: f32) -> Gesture {
        let slots = (0..4)
            .map(|n| {
                let axis = n as f32 * 64.0 * scale;
                (
                    n + 1,
                    if horizontal {
                        r(axis, 200.0 * scale, 64.0 * scale, 64.0 * scale)
                    } else {
                        r(200.0 * scale, axis, 64.0 * scale, 64.0 * scale)
                    },
                )
            })
            .collect::<Vec<_>>();
        let image = slots[1].1;
        Gesture::new(
            2,
            Point::from_xy(image.x() + 11.0 * scale, image.y() + 20.0 * scale),
            image,
            slots,
            scale,
            horizontal,
        )
    }
    #[test]
    fn threshold_is_sticky_and_dpi_scaled_and_preserves_grab_offset() {
        let mut g = gesture(true, 2.0);
        let start = g.cursor;
        g.update(Point::from_xy(start.x + 12.0, start.y));
        assert!(!g.moved);
        g.update(Point::from_xy(start.x + 13.0, start.y));
        assert!(g.moved);
        assert_eq!(g.image_origin(), Point::from_xy(141.0, 400.0));
        g.update(start);
        assert!(g.moved);
    }
    #[test]
    fn destination_is_final_index_for_both_axes_and_every_dpi() {
        for horizontal in [true, false] {
            for scale in [1.0, 1.25, 2.0] {
                let mut g = gesture(horizontal, scale);
                let cross = 220.0 * scale;
                g.update(if horizontal {
                    Point::from_xy(0.0, cross)
                } else {
                    Point::from_xy(cross, 0.0)
                });
                assert_eq!(g.destination, 0);
                assert!(g.near);
                g.update(if horizontal {
                    Point::from_xy(250.0 * scale, cross)
                } else {
                    Point::from_xy(cross, 250.0 * scale)
                });
                assert_eq!(g.destination, 3);
                assert!(g.near);
                g.update(if horizontal {
                    Point::from_xy(140.0 * scale, cross)
                } else {
                    Point::from_xy(cross, 140.0 * scale)
                });
                assert_eq!(g.destination, 1);
            }
        }
    }
    #[test]
    fn remove_zone_uses_dock_slots_not_the_moving_ghost() {
        let mut g = gesture(true, 1.25);
        g.update(Point::from_xy(150.0, 100.0));
        assert!(!g.near);
        g.update(Point::from_xy(150.0, 275.0));
        assert!(g.near);
    }
    #[test]
    fn cursor_frame_preserves_icon_pixels_and_grab_point_outside_the_dock() {
        let mut image = Pixmap::new(64, 64).unwrap();
        image.fill(tiny_skia::Color::from_rgba8(20, 110, 210, 255));
        let mut drag = Drag::new(gesture(true, 1.0), image);
        drag.gesture.update(Point::from_xy(150.0, 220.0));
        let (near, at) = drag.frame(1.0);
        assert_eq!((at.x, at.y), (131, 192));
        assert!(near.pixel(20, 20).unwrap().blue() > near.pixel(20, 20).unwrap().red());
        assert!(near.pixel(20, 20).unwrap().alpha() > 200);
        drag.gesture.update(Point::from_xy(-300.0, -200.0));
        let (outside, at) = drag.frame(1.0);
        assert_eq!((at.x, at.y), (-319, -228));
        assert!(outside.pixel(20, 20).unwrap().alpha() < near.pixel(20, 20).unwrap().alpha());
        assert!(outside
            .pixels()
            .iter()
            .any(|pixel| pixel.red() > 180 && pixel.red() > pixel.blue()));
        assert!(drag.overlay.is_none());
    }
    #[test]
    fn preview_and_commit_agree_without_mutating_the_source_or_locked_items() {
        use aegis_core::config::{DockConfig, DockItem};
        let mut source = DockConfig {
            items: (1..=4)
                .map(|id| DockItem {
                    id,
                    ..Default::default()
                })
                .collect(),
            ..Default::default()
        };
        let mut g = gesture(true, 1.0);
        assert!(!g.apply_to(&mut source));
        g.update(Point::from_xy(250.0, 220.0));
        let mut preview = source.clone();
        assert!(g.apply_to(&mut preview));
        assert_eq!(
            source.items.iter().map(|item| item.id).collect::<Vec<_>>(),
            [1, 2, 3, 4]
        );
        let mut committed = source.clone();
        assert!(g.apply_to(&mut committed));
        assert_eq!(preview.items, committed.items);
        assert_eq!(
            committed
                .items
                .iter()
                .map(|item| item.id)
                .collect::<Vec<_>>(),
            [1, 3, 4, 2]
        );
        source.behavior.lock_items = true;
        let snapshot = source.clone();
        assert!(!g.apply_to(&mut source));
        assert_eq!(source, snapshot);
        source.behavior.lock_items = false;
        g.update(Point::from_xy(250.0, 0.0));
        assert!(g.apply_to(&mut source));
        assert_eq!(
            source.items.iter().map(|item| item.id).collect::<Vec<_>>(),
            [1, 3, 4]
        );
    }
    #[test]
    fn timer_only_samples_follow_cursor_and_release_at_the_last_sampled_destination() {
        use aegis_core::config::{DockConfig, DockItem};
        let config = DockConfig {
            items: (1..=4)
                .map(|id| DockItem {
                    id,
                    ..Default::default()
                })
                .collect(),
            ..Default::default()
        };
        let mut g = gesture(true, 1.0);
        assert_eq!(g.sample(Point::from_xy(77.0, 220.0), true), Sample::Pending);
        assert_eq!(
            g.sample(Point::from_xy(250.0, 220.0), true),
            Sample::Dragging
        );
        assert_eq!(g.image_origin(), Point::from_xy(239.0, 200.0));
        assert_eq!(
            g.sample(Point::from_xy(250.0, 220.0), false),
            Sample::Released
        );
        let mut reordered = config.clone();
        assert!(g.apply_to(&mut reordered));
        assert_eq!(
            reordered
                .items
                .iter()
                .map(|item| item.id)
                .collect::<Vec<_>>(),
            [1, 3, 4, 2]
        );
        assert_eq!(
            g.sample(Point::from_xy(600.0, -300.0), true),
            Sample::Dragging
        );
        assert_eq!(
            g.sample(Point::from_xy(600.0, -300.0), false),
            Sample::Released
        );
        let mut removed = config;
        assert!(g.apply_to(&mut removed));
        assert_eq!(
            removed.items.iter().map(|item| item.id).collect::<Vec<_>>(),
            [1, 3, 4]
        );
    }
    #[test]
    fn reflow_is_continuous_when_retargeted_and_returns_exact_targets() {
        let mut motion = Reflow::default();
        let a = r(0.0, 0.0, 64.0, 64.0);
        let b = r(100.0, 0.0, 96.0, 96.0);
        motion.seed([(1, a)].into_iter(), 0);
        assert_eq!(motion.apply(&[1], &[b], 0, true), vec![a]);
        let middle = motion.apply(&[1], &[b], 75, true)[0];
        assert_eq!(middle.x(), 50.0);
        assert_eq!(motion.apply(&[1], &[a], 75, false), vec![middle]);
        assert_eq!(motion.apply(&[1], &[a], 225, false), vec![a]);
        assert!(!motion.active(225));
        assert_eq!(motion.apply(&[1], &[b], 226, false), vec![b]);
    }
    #[test]
    fn reflow_follows_stable_ids_after_commit_and_origin_changes() {
        let mut motion = Reflow::default();
        let a = r(0.0, 0.0, 64.0, 64.0);
        let b = r(64.0, 0.0, 64.0, 64.0);
        motion.seed([(1, a), (2, b)].into_iter(), 0);
        motion.translate(-20.0, 10.0);
        let values = motion.apply(&[2, 1], &[a, b], 0, false);
        assert_eq!(values[0].x(), 44.0);
        assert_eq!(values[1].x(), -20.0);
        assert_eq!(values[0].y(), 10.0);
        assert_eq!(motion.apply(&[2, 1], &[a, b], 150, false), vec![a, b]);
    }
}
