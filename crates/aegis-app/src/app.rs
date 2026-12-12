use crate::motion::LinearTween as Tween;
use crate::{
    graphics::{self, Icons, Surface},
    now,
};
use aegis_core::{config::*, layout::LayoutParams};
use std::{
    path::PathBuf,
    time::{Instant, SystemTime},
};
use tiny_skia::{Pixmap, Rect, Transform};
use windows::{
    core::*,
    Win32::{
        Foundation::*,
        Graphics::Gdi::*,
        UI::{HiDpi::*, WindowsAndMessaging::*},
    },
};

pub struct App {
    pub config: DockConfig,
    pub path: PathBuf,
    pub hwnd: HWND,
    pub surface: Surface,
    pub drag: Option<crate::drag::Drag>,
    pub reflow: crate::drag::Reflow,
    pub bounds: Vec<Rect>,
    pub draw_bounds: Vec<Option<Rect>>,
    pub panel_bounds: Option<Rect>,
    pub label_bounds: Option<Rect>,
    pub indicator_bounds: Vec<Option<Rect>>,
    pub hovered: Option<usize>,
    pub horizontal: bool,
    pub scale: f32,
    pub origin: POINT,
    pub monitor: RECT,
    layout_monitor: Option<RECT>,
    pub appbar: Option<crate::appbar::AppBar>,
    pub width: i32,
    pub height: i32,
    pub start: Instant,
    pub pointer: Option<f32>,
    pub zoom: Tween,
    pub hide: Tween,
    pub hidden: bool,
    pub inside: bool,
    pub leave_at: u64,
    edge_since: Option<u64>,
    pub bounce: Option<(u64, u64)>,
    pub last_seen_block_ts: u64,
    pub blocked_toast: Option<(String, u64)>,
    pub processes: Vec<(u64, HANDLE)>,
    pub tray: crate::tray::Tray,
    pub desktop: crate::desktop::Desktop,
    pub pending_action: Option<crate::actions::Request>,
    pub popup_active: bool,
    pub undo: crate::undo::UndoHistory,
    manual_hidden: bool,
    icons: Icons,
    modified: Option<SystemTime>,
    skin: Option<crate::skin::Skin>,
    alternate_icons: std::collections::HashMap<u64, String>,
    recycle_full: bool,
    saved: DockConfig,
    loaded_fonts: aegis_fonts::FontRegistration,
}
impl App {
    pub fn new(config: DockConfig, path: PathBuf) -> Self {
        let modified = std::fs::metadata(&path).and_then(|m| m.modified()).ok();
        let duration = config.appearance.zoom_duration_ms;
        let hide_duration = if config.behavior.autohide_steps > 0 {
            config.behavior.autohide_steps
        } else {
            180
        };
        let alternate_icons = crate::shell::alternate_icons(&config);
        let last_seen_block_ts = aegis_gitguard::read_last_block(
            &aegis_gitguard::default_last_block_path(),
        )
        .map(|ev| ev.timestamp_secs)
        .unwrap_or(0);
        Self {
            saved: config.clone(),
            config,
            path,
            hwnd: HWND::default(),
            surface: Surface::default(),
            drag: None,
            reflow: Default::default(),
            bounds: vec![],
            draw_bounds: vec![],
            panel_bounds: None,
            label_bounds: None,
            indicator_bounds: vec![],
            hovered: None,
            horizontal: true,
            scale: 1.0,
            origin: POINT::default(),
            monitor: RECT::default(),
            layout_monitor: None,
            appbar: None,
            width: 1,
            height: 1,
            start: Instant::now(),
            pointer: None,
            zoom: Tween::new(0.0, 0.0, 0, duration),
            hide: Tween::new(0.0, 0.0, 0, hide_duration),
            hidden: false,
            inside: false,
            leave_at: 0,
            edge_since: None,
            bounce: None,
            last_seen_block_ts,
            blocked_toast: None,
            processes: vec![],
            tray: crate::tray::Tray::default(),
            desktop: crate::desktop::Desktop::default(),
            pending_action: None,
            popup_active: false,
            undo: Default::default(),
            manual_hidden: false,
            icons: Icons::new(),
            modified,
            skin: None,
            alternate_icons,
            recycle_full: unsafe { crate::shell::recycle_nonempty() },
            loaded_fonts: aegis_fonts::FontRegistration::default(),
        }
    }
    pub fn ensure_label_font_loaded(&mut self) {
        if let Err(error) = self
            .loaded_fonts
            .ensure_family_from_current_module(&self.config.appearance.label.font)
        {
            eprintln!("bundled fonts: {error}");
        }
    }
    pub fn loaded_font_faces(&self) -> usize {
        self.loaded_fonts.len()
    }
    pub fn seed(&mut self) {
        if self.path.exists() || !self.config.items.is_empty() {
            return;
        }
        for (label, target) in [
            ("Explorer", "explorer.exe"),
            ("Notepad", "notepad.exe"),
            ("Recycle Bin", "shell:RecycleBinFolder"),
        ] {
            self.config.add_item(
                DockItem {
                    id: 0,
                    label: label.into(),
                    kind: ItemKind::Shortcut {
                        target: target.into(),
                        args: String::new(),
                        workdir: String::new(),
                    },
                    icon: None,
                    icon_index: 0,
                    ..Default::default()
                },
                None,
            );
        }
        self.save();
    }
    pub fn save(&mut self) {
        let mut merge_error = None;
        let result = DockConfig::update(&self.path, |latest| {
            match crate::persistence::merge(&self.saved, &self.config, latest.clone()) {
                Ok(config) => *latest = config,
                Err(error) => merge_error = Some(error),
            }
        })
        .map_err(|error| error.to_string());
        let result = if let Some(error) = merge_error {
            Err(error)
        } else {
            result
        };
        match result {
            Ok(config) => {
                self.saved = config.clone();
                self.config = config;
            }
            Err(error) => {
                eprintln!("save config: {error}");
                return;
            }
        }
        self.modified = std::fs::metadata(&self.path)
            .and_then(|m| m.modified())
            .ok();
    }
    pub fn delete_item(&mut self, id: u64) -> bool {
        let result = self.undo.delete(&self.path, &self.saved, &self.config, id);
        self.adopt_item_transaction(result)
    }
    pub fn restore_item(&mut self) -> bool {
        let result = self.undo.restore(&self.path, &self.saved, &self.config);
        self.adopt_item_transaction(result)
    }
    fn adopt_item_transaction(
        &mut self,
        result: std::result::Result<crate::undo::UndoTransaction, crate::undo::UndoError>,
    ) -> bool {
        match result {
            Ok(transaction) => {
                let _outcome = transaction.outcome;
                self.saved = transaction.config.clone();
                self.config = transaction.config;
                self.alternate_icons = crate::shell::alternate_icons(&self.config);
                self.modified = std::fs::metadata(&self.path)
                    .and_then(|m| m.modified())
                    .ok();
                true
            }
            Err(error) => {
                eprintln!("item transaction: {error}");
                false
            }
        }
    }
    fn params(&self) -> LayoutParams {
        let a = &self.config.appearance;
        LayoutParams {
            icon_size: a.icon_size as f32 * self.scale,
            zoom_size: a.zoom_size as f32 * self.scale,
            zoom_width: a.zoom_width,
            spacing: a.spacing as f32 * self.scale,
            separator_size: (a.icon_size as f32 * self.scale * a.separator_ratio).max(
                self.skin
                    .as_ref()
                    .and_then(|skin| skin.separator.as_ref())
                    .map(|image| {
                        if self.horizontal {
                            image.width() as f32
                        } else {
                            image.height() as f32
                        }
                    })
                    .unwrap_or(0.0),
            ),
        }
    }
    fn kinds(&self) -> Vec<bool> {
        self.config
            .items
            .iter()
            .map(|i| matches!(i.kind, ItemKind::Separator))
            .collect()
    }
    pub fn rest_start(&self) -> f32 {
        ((if self.horizontal {
            self.width
        } else {
            self.height
        }) as f32
            - crate::fidelity::resting_length(&self.params(), &self.kinds()))
            / 2.0
    }

    pub unsafe fn reposition(&mut self) {
        if self.drag.is_some() {
            crate::input::cancel_drag(self);
            self.reflow.clear();
        }
        let previous_origin = self.origin;
        self.horizontal = matches!(self.config.edge, Edge::Bottom | Edge::Top);
        let mut monitors = Vec::<(HMONITOR, MONITORINFO)>::new();
        let _ = EnumDisplayMonitors(
            None,
            None,
            Some(enum_monitor),
            LPARAM((&mut monitors as *mut Vec<(HMONITOR, MONITORINFO)>) as isize),
        );
        monitors.sort_by_key(|(_, m)| {
            if m.dwFlags & MONITORINFOF_PRIMARY != 0 {
                0
            } else {
                1
            }
        });
        if let Some((monitor, info)) = monitors
            .get(self.config.monitor as usize)
            .or_else(|| monitors.first())
        {
            self.monitor = info.rcMonitor;
            let (mut x, mut y) = (96, 96);
            let _ = GetDpiForMonitor(*monitor, MDT_EFFECTIVE_DPI, &mut x, &mut y);
            self.scale = (x as f32 / 96.0).max(0.5);
        }
        self.skin = crate::skin::Skin::load(
            self.config.appearance.skin.as_deref(),
            self.config.edge,
            self.scale,
        );
        let outside = self
            .skin
            .as_ref()
            .map(|skin| skin.spec.outside)
            .unwrap_or_default();
        let p = self.params();
        let resting = crate::fidelity::resting_length(&p, &self.kinds());
        let mut length = resting
            + (p.zoom_size - p.icon_size) * p.zoom_width * 2.0
            + 40.0 * self.scale
            + (if self.horizontal {
                outside.left + outside.right
            } else {
                outside.top + outside.bottom
            }) as f32;
        if self.config.appearance.hover_effect == 3 {
            length = length.max(resting * p.zoom_size / p.icon_size.max(1.0) + 40.0 * self.scale);
        }
        let label_room = if self.horizontal {
            90.0 * self.scale
        } else {
            self.config
                .items
                .iter()
                .map(|item| item.label.encode_utf16().count())
                .max()
                .unwrap_or(8) as f32
                * self.config.appearance.label.size
                * self.scale
                + 24.0 * self.scale
        };
        let depth = p.zoom_size
            + label_room
            + (if self.horizontal {
                outside.top + outside.bottom
            } else {
                outside.left + outside.right
            }) as f32;
        self.layout_monitor = None;
        if let Some(bar) = &mut self.appbar {
            let request = (self.config.behavior.reserve_space
                && !self.config.behavior.autohide
                && !self.manual_hidden)
                .then_some(crate::appbar::Request {
                    monitor: self.monitor,
                    edge: self.config.edge,
                    thickness: crate::appbar::rest_thickness(
                        p.icon_size,
                        self.config.appearance.background_padding as f32 * self.scale,
                        if self.horizontal {
                            outside.top
                        } else {
                            outside.left
                        } as f32,
                        if self.horizontal {
                            outside.bottom
                        } else {
                            outside.right
                        } as f32,
                        self.config.appearance.edge_offset as f32 * self.scale,
                    ),
                });
            match bar.sync(request) {
                Ok(area) => self.layout_monitor = area.map(|area| area.placement_monitor()),
                Err(error) => eprintln!("reserve dock space: {error}"),
            }
        }
        let m = self.layout_monitor.unwrap_or(self.monitor);
        let (along, cross) = if self.horizontal {
            (m.right - m.left, m.bottom - m.top)
        } else {
            (m.bottom - m.top, m.right - m.left)
        };
        let (length, depth) = (
            length.clamp(140.0, 16384.0) as i32,
            depth.min(cross as f32) as i32,
        );
        self.width = if self.horizontal { length } else { depth };
        self.height = if self.horizontal { depth } else { length };
        let offset = (self.config.appearance.edge_offset as f32 * self.scale).round() as i32;
        let center = (self.config.appearance.centre_offset as f32 * self.scale
            + self.config.appearance.centre_offset_percent / 100.0
                * (along as f32 - crate::fidelity::resting_length(&p, &self.kinds()))
                / 2.0) as i32;
        self.origin = match self.config.edge {
            Edge::Bottom => POINT {
                x: m.left + (along - length) / 2 + center,
                y: m.bottom - depth - offset + outside.bottom,
            },
            Edge::Top => POINT {
                x: m.left + (along - length) / 2 + center,
                y: m.top + offset - outside.top,
            },
            Edge::Left => POINT {
                x: m.left + offset - outside.left,
                y: m.top + (along - length) / 2 + center,
            },
            Edge::Right => POINT {
                x: m.right - depth - offset + outside.right,
                y: m.top + (along - length) / 2 + center,
            },
        };
        self.reflow.translate(
            (previous_origin.x - self.origin.x) as f32,
            (previous_origin.y - self.origin.y) as f32,
        );
        self.icons.clear();
        let time = now(self.start);
        self.zoom = Tween::new(
            self.zoom.value(time),
            if self.inside { 1.0 } else { 0.0 },
            time,
            self.config.appearance.zoom_duration_ms,
        );
        let duration = if self.config.behavior.autohide_steps > 0 {
            self.config.behavior.autohide_steps
        } else {
            180
        };
        self.hide = Tween::new(
            self.hide.value(time),
            if self.hidden { 1.0 } else { 0.0 },
            time,
            duration,
        );
        let z = if self.appbar.as_ref().is_some_and(|bar| bar.fullscreen()) {
            HWND_BOTTOM
        } else {
            match self.config.behavior.layering {
                Layering::AlwaysOnTop => HWND_TOPMOST,
                Layering::Normal => HWND_NOTOPMOST,
                Layering::Desktop => HWND_BOTTOM,
            }
        };
        self.desktop.sync(self.hwnd, &self.config);
        if !self.hwnd.0.is_null() {
            self.tray
                .sync(self.hwnd, self.config.behavior.show_tray_icon);
            let _ = SetWindowPos(
                self.hwnd,
                z,
                self.origin.x,
                self.origin.y,
                self.width,
                self.height,
                SWP_NOACTIVATE,
            );
            if self.config.behavior.autohide {
                SetTimer(self.hwnd, 4, 50, None);
            } else {
                let _ = KillTimer(self.hwnd, 4);
                self.hidden = false;
                self.hide = Tween::new(0.0, 0.0, now(self.start), duration);
            }
        }
    }

    fn icon_source(&self, item: &DockItem) -> (String, i32, bool) {
        if self.recycle_full && item.is_recycle_bin() {
            if let Some(path) = &item.icon_full {
                return (
                    path.to_string_lossy().into_owned(),
                    item.icon_full_index,
                    true,
                );
            }
            if let Some(path) = self.alternate_icons.get(&item.id) {
                return (path.clone(), item.icon_index, true);
            }
        }
        let key = item
            .icon
            .as_ref()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_else(|| match &item.kind {
                ItemKind::Shortcut { .. } if item.is_recycle_bin() => {
                    "shell:RecycleBinFolder".into()
                }
                ItemKind::Shortcut { target, .. } => target.clone(),
                _ => String::new(),
            });
        (key, item.icon_index, item.icon.is_some())
    }
    /// Snapshot the actual icon pixels, excluding the dock background, at the grab size.
    pub fn drag_image(&mut self, index: usize) -> Option<(Pixmap, Rect)> {
        let item = self.config.items.get(index)?;
        let rect = self
            .draw_bounds
            .get(index)
            .copied()
            .flatten()
            .unwrap_or(*self.bounds.get(index)?);
        let mut pix = Pixmap::new(
            rect.width().round().max(1.0) as u32,
            rect.height().round().max(1.0) as u32,
        )?;
        let dest = Rect::from_xywh(0.0, 0.0, pix.width() as f32, pix.height() as f32)?;
        let a = &self.config.appearance;
        if matches!(item.kind, ItemKind::Separator) {
            if let Some(skin) = &self.skin {
                if let Some(image) = &skin.separator {
                    graphics::nine_slice_alpha(
                        &mut pix,
                        image,
                        dest,
                        &skin.spec.separator_slice,
                        a.background_opacity,
                    );
                    return Some((pix, rect));
                }
            }
            let mut paint = tiny_skia::Paint::default();
            paint.set_color_rgba8(190, 200, 220, 150);
            pix.fill_rect(dest, &paint, Transform::identity(), None);
        } else {
            let (key, icon_index, explicit) = self.icon_source(item);
            if let Some(image) =
                self.icons
                    .get(&key, pix.width(), pix.height(), icon_index, explicit)
            {
                let ratio = (rect.width() - a.icon_size as f32 * self.scale)
                    / ((a.zoom_size - a.icon_size) as f32 * self.scale).max(1.0);
                let opacity = if a.zoom_opaque {
                    a.opacity + (1.0 - a.opacity) * ratio.clamp(0.0, 1.0)
                } else {
                    a.opacity
                };
                pix.draw_pixmap(
                    0,
                    0,
                    image.as_ref(),
                    &tiny_skia::PixmapPaint {
                        opacity,
                        ..Default::default()
                    },
                    Transform::identity(),
                    None,
                );
            } else {
                let mut paint = tiny_skia::Paint::default();
                paint.set_color_rgba8(83, 144, 218, (a.opacity * 255.0) as u8);
                pix.fill_rect(dest, &paint, Transform::identity(), None);
            }
        }
        Some((pix, rect))
    }
    pub fn indicator_artwork(&self) -> &'static str {
        if self
            .skin
            .as_ref()
            .is_some_and(|skin| skin.indicator.is_some())
        {
            "installed-runtime"
        } else {
            "jhj-procedural-v1"
        }
    }

    pub unsafe fn render_frame(&mut self) -> Result<Pixmap> {
        let layout_monitor = self.layout_monitor.unwrap_or(self.monitor);
        let Some(mut pix) = Pixmap::new(self.width as u32, self.height as u32) else {
            return Err(Error::new(E_FAIL, "dock bitmap too large"));
        };
        let time = now(self.start);
        let preview = self
            .drag
            .as_ref()
            .filter(|drag| drag.gesture.moved)
            .map(|drag| {
                let mut config = self.config.clone();
                drag.gesture.apply_to(&mut config);
                config
            });
        let layout_config = preview.as_ref().unwrap_or(&self.config);
        let layout_indices: Vec<_> = self
            .config
            .items
            .iter()
            .map(|item| {
                layout_config
                    .items
                    .iter()
                    .position(|candidate| candidate.id == item.id)
            })
            .collect();
        let previous_bounds = self.bounds.clone();
        let kinds: Vec<_> = layout_config
            .items
            .iter()
            .map(|item| matches!(item.kind, ItemKind::Separator))
            .collect();
        let rest = ((if self.horizontal {
            self.width
        } else {
            self.height
        }) as f32
            - crate::fidelity::resting_length(&self.params(), &kinds))
            / 2.0;
        let slots = crate::fidelity::compute(
            &self.params(),
            &kinds,
            self.pointer.map(|point| point + self.rest_start() - rest),
            self.zoom.value(time),
            self.config.appearance.hover_effect,
        );
        let pad = self.config.appearance.background_padding as f32 * self.scale;
        let outside = self
            .skin
            .as_ref()
            .map(|skin| skin.spec.outside)
            .unwrap_or_default();
        let mut base = match self.config.edge {
            Edge::Bottom => self.height as f32 - pad - outside.bottom as f32,
            Edge::Top => pad + outside.top as f32,
            Edge::Left => pad + outside.left as f32,
            Edge::Right => self.width as f32 - pad - outside.right as f32,
        };
        self.bounds.clear();
        self.label_bounds = None;
        for (i, slot) in slots.iter().enumerate() {
            let size = slot.size;
            let bounce = self
                .bounce
                .filter(|(id, _)| *id == self.config.items[i].id)
                .map(|(_, start)| {
                    if self.config.appearance.activation_effect == 2 {
                        return (((time - start) as f32 * std::f32::consts::PI / 700.0)
                            .sin()
                            .abs()
                            * size
                            * 0.25)
                            .round();
                    }
                    let progress = ((time - start) as f32 / 650.0).min(1.0);
                    (progress * std::f32::consts::PI * 2.0).sin().abs()
                        * (1.0 - progress)
                        * 22.0
                        * self.scale
                })
                .unwrap_or(0.0);
            let axis = rest + slot.center - size / 2.0;
            let cross = match self.config.edge {
                Edge::Bottom | Edge::Right => base - size - bounce,
                Edge::Top | Edge::Left => base + bounce,
            };
            let (x, y, w, h) = if self.horizontal {
                (axis, cross, size, size)
            } else {
                (cross, axis, size, size)
            };
            self.bounds
                .push(Rect::from_xywh(x, y, w.max(1.0), h.max(1.0)).unwrap());
        }
        let exact = (!layout_config.items.is_empty() && self.config.appearance.hover_effect <= 3)
            .then(|| {
                Rect::from_ltrb(
                    layout_monitor.left as f32,
                    layout_monitor.top as f32,
                    layout_monitor.right as f32,
                    layout_monitor.bottom as f32,
                )
            })
            .flatten()
            .map(|monitor_rect| {
                crate::quantized::compute(crate::quantized::Params {
                    config: layout_config,
                    monitor: monitor_rect,
                    scale: self.scale,
                    cursor: self.pointer.map(|axis| {
                        axis + self.rest_start()
                            + if self.horizontal {
                                self.origin.x
                            } else {
                                self.origin.y
                            } as f32
                    }),
                    zoom: self.zoom.value(time),
                    outside: self
                        .skin
                        .as_ref()
                        .map(|skin| skin.logical_outside)
                        .unwrap_or_default(),
                    separator_native: self
                        .skin
                        .as_ref()
                        .and_then(|skin| skin.separator_native)
                        .map(|(w, h)| (w as f32, h as f32))
                        .unwrap_or(if self.horizontal {
                            (2.0, 59.0)
                        } else {
                            (59.0, 2.0)
                        }),
                })
            });
        let local = |rect: Rect| {
            Rect::from_xywh(
                rect.x() - self.origin.x as f32,
                rect.y() - self.origin.y as f32,
                rect.width(),
                rect.height(),
            )
            .unwrap()
        };
        if let Some(frame) = &exact {
            self.bounds = frame.items.iter().copied().map(local).collect();
            base = frame.baseline
                - if self.horizontal {
                    self.origin.y
                } else {
                    self.origin.x
                } as f32;
            if let Some((id, start)) = self.bounce {
                if let Some((index, rect)) = layout_config
                    .items
                    .iter()
                    .position(|item| item.id == id)
                    .and_then(|index| self.bounds.get(index).copied().map(|rect| (index, rect)))
                {
                    let bounce = if self.config.appearance.activation_effect == 2 {
                        (((time - start) as f32 * std::f32::consts::PI / 700.0)
                            .sin()
                            .abs()
                            * rect.width().max(rect.height())
                            * 0.25)
                            .round()
                    } else {
                        let progress = ((time - start) as f32 / 650.0).min(1.0);
                        (progress * std::f32::consts::PI * 2.0).sin().abs()
                            * (1.0 - progress)
                            * 22.0
                            * self.scale
                    };
                    let direction = if matches!(self.config.edge, Edge::Bottom | Edge::Right) {
                        -bounce
                    } else {
                        bounce
                    };
                    self.bounds[index] = Rect::from_xywh(
                        rect.x() + if self.horizontal { 0.0 } else { direction },
                        rect.y() + if self.horizontal { direction } else { 0.0 },
                        rect.width(),
                        rect.height(),
                    )
                    .unwrap();
                }
            }
        }
        let a = &self.config.appearance;
        let (begin, end) = if let (Some(first), Some(last)) = (slots.first(), slots.last()) {
            (
                rest + first.center - first.size / 2.0,
                rest + last.center + last.size / 2.0,
            )
        } else {
            (self.rest_start() - 35.0, self.rest_start() + 35.0)
        };
        let icon_size = a.icon_size as f32 * self.scale;
        let cross = match self.config.edge {
            Edge::Bottom | Edge::Right => base - icon_size,
            _ => base,
        };
        let rect = if self.horizontal {
            Rect::from_xywh(
                begin - pad - outside.left as f32,
                cross - pad - outside.top as f32,
                end - begin + pad * 2.0 + (outside.left + outside.right) as f32,
                icon_size + pad * 2.0 + (outside.top + outside.bottom) as f32,
            )
        } else {
            Rect::from_xywh(
                cross - pad - outside.left as f32,
                begin - pad - outside.top as f32,
                icon_size + pad * 2.0 + (outside.left + outside.right) as f32,
                end - begin + pad * 2.0 + (outside.top + outside.bottom) as f32,
            )
        };
        let rect = exact
            .as_ref()
            .and_then(|frame| frame.panel)
            .map(local)
            .or(rect);
        self.panel_bounds = rect;
        if let Some(rect) = rect {
            let mut background = Pixmap::new(self.width as u32, self.height as u32)
                .ok_or_else(|| Error::from_hresult(E_OUTOFMEMORY))?;
            if let Some(skin) = &self.skin {
                graphics::nine_slice(&mut background, &skin.background, rect, &skin.spec.slice);
            } else {
                graphics::panel(&mut background, rect, self.scale);
            }
            pix.draw_pixmap(
                0,
                0,
                background.as_ref(),
                &tiny_skia::PixmapPaint {
                    opacity: a.background_opacity,
                    ..Default::default()
                },
                Transform::identity(),
                None,
            );
        }
        let layout_bounds = std::mem::take(&mut self.bounds);
        let targets: Vec<_> = layout_indices
            .iter()
            .enumerate()
            .map(|(index, position)| {
                position
                    .and_then(|p| layout_bounds.get(p))
                    .copied()
                    .or_else(|| previous_bounds.get(index).copied())
                    .unwrap_or_else(|| Rect::from_xywh(0.0, 0.0, 1.0, 1.0).unwrap())
            })
            .collect();
        let ids: Vec<_> = self.config.items.iter().map(|item| item.id).collect();
        self.bounds = self.reflow.apply(&ids, &targets, time, preview.is_some());
        if let Some(drag) = self
            .drag
            .as_ref()
            .filter(|drag| drag.gesture.moved && drag.gesture.near)
        {
            if let Some(index) = ids.iter().position(|id| *id == drag.gesture.id) {
                crate::drag::gap(&mut pix, targets[index], self.scale);
            }
        }
        self.draw_bounds = vec![None; self.bounds.len()];
        self.indicator_bounds = vec![None; self.bounds.len()];
        for (index, (item, rect)) in self.config.items.iter().zip(&self.bounds).enumerate() {
            if self
                .drag
                .as_ref()
                .is_some_and(|drag| drag.gesture.moved && drag.gesture.id == item.id)
            {
                continue;
            }
            if matches!(item.kind, ItemKind::Separator) {
                if let Some(skin) = &self.skin {
                    if let Some(image) = &skin.separator {
                        let (x, y, w, h) = if self.horizontal {
                            (
                                rect.x() + rect.width() / 2.0 - image.width() as f32 / 2.0,
                                base - icon_size - pad,
                                image.width() as f32,
                                icon_size + pad * 2.0,
                            )
                        } else {
                            (
                                base - icon_size - pad,
                                rect.y() + rect.height() / 2.0 - image.height() as f32 / 2.0,
                                icon_size + pad * 2.0,
                                image.height() as f32,
                            )
                        };
                        let x = if matches!(self.config.edge, Edge::Left) {
                            base - pad
                        } else {
                            x
                        };
                        let y = if matches!(self.config.edge, Edge::Top) {
                            base - pad
                        } else {
                            y
                        };
                        if let Some(target) = exact
                            .as_ref()
                            .and_then(|frame| {
                                layout_indices[index]
                                    .and_then(|position| frame.separators[position])
                            })
                            .map(local)
                            .or_else(|| {
                                Rect::from_xywh(
                                    x.floor(),
                                    y.floor(),
                                    w.round().max(1.0),
                                    h.round().max(1.0),
                                )
                            })
                        {
                            let target = Rect::from_xywh(
                                target.x() + rect.x() - targets[index].x(),
                                target.y() + rect.y() - targets[index].y(),
                                target.width(),
                                target.height(),
                            )
                            .unwrap();
                            self.draw_bounds[index] = Some(target);
                            graphics::nine_slice_alpha(
                                &mut pix,
                                image,
                                target,
                                &skin.spec.separator_slice,
                                a.background_opacity,
                            );
                        }
                        continue;
                    }
                }
                let mut paint = tiny_skia::Paint::default();
                paint.set_color_rgba8(190, 200, 220, 150);
                let separator = if self.horizontal {
                    Rect::from_xywh(
                        rect.x() + rect.width() / 2.0,
                        rect.y() + 6.0,
                        2.0,
                        rect.height() - 12.0,
                    )
                } else {
                    Rect::from_xywh(
                        rect.x() + 6.0,
                        rect.y() + rect.height() / 2.0,
                        rect.width() - 12.0,
                        2.0,
                    )
                };
                if let Some(rect) = separator {
                    self.draw_bounds[index] = Some(rect);
                    pix.fill_rect(rect, &paint, Transform::identity(), None);
                }
                continue;
            }
            let (key, icon_index, explicit) = self.icon_source(item);
            if let Some(icon) = self.icons.get(
                &key,
                rect.width().round().max(1.0) as u32,
                rect.height().round().max(1.0) as u32,
                icon_index,
                explicit,
            ) {
                let paint = tiny_skia::PixmapPaint {
                    opacity: if a.zoom_opaque {
                        let ratio = (rect.width() - a.icon_size as f32 * self.scale)
                            / ((a.zoom_size - a.icon_size) as f32 * self.scale).max(1.0);
                        a.opacity + (1.0 - a.opacity) * ratio.clamp(0.0, 1.0)
                    } else {
                        a.opacity
                    },
                    ..Default::default()
                };
                pix.draw_pixmap(
                    rect.x() as i32,
                    rect.y() as i32,
                    icon.as_ref(),
                    &paint,
                    Transform::identity(),
                    None,
                );
            } else {
                let mut paint = tiny_skia::Paint::default();
                paint.set_color_rgba8(83, 144, 218, (a.opacity * 255.0) as u8);
                pix.fill_rect(*rect, &paint, Transform::identity(), None);
            }
            if self.config.behavior.show_running_indicator
                && (self.desktop.is_running(item.id)
                    || self.processes.iter().any(|(id, _)| *id == item.id))
            {
                self.indicator_bounds[index] = Some(
                    if let Some(image) = self.skin.as_ref().and_then(|skin| skin.indicator.as_ref())
                    {
                        let w = image.width() as f32;
                        let h = image.height() as f32;
                        let (x, y) = match self.config.edge {
                            Edge::Bottom => {
                                (rect.x() + rect.width() / 2.0 - w / 2.0, base + self.scale)
                            }
                            Edge::Top => (
                                rect.x() + rect.width() / 2.0 - w / 2.0,
                                base - self.scale - h,
                            ),
                            Edge::Left => (
                                base - self.scale - w,
                                rect.y() + rect.height() / 2.0 - h / 2.0,
                            ),
                            Edge::Right => {
                                (base + self.scale, rect.y() + rect.height() / 2.0 - h / 2.0)
                            }
                        };
                        let target = Rect::from_xywh(x.round(), y.round(), w, h).unwrap();
                        graphics::nine_slice(&mut pix, image, target, &Default::default());
                        target
                    } else {
                        crate::indicator::draw(&mut pix, *rect, base, self.config.edge, self.scale)
                    },
                );
            }
            if self.drag.as_ref().is_none_or(|drag| !drag.gesture.moved)
                && self.hovered == Some(index)
                && a.show_labels
            {
                self.label_bounds = crate::text::label(
                    &mut pix,
                    &item.label,
                    &a.label,
                    crate::text::Placement {
                        icon: *rect,
                        peak: (a.icon_size as f32
                            + (a.zoom_size - a.icon_size) as f32 * self.zoom.value(time))
                            * self.scale,
                        edge: self.config.edge,
                        scale: self.scale,
                        monitor: Rect::from_ltrb(
                            (self.monitor.left - self.origin.x) as f32,
                            (self.monitor.top - self.origin.y) as f32,
                            (self.monitor.right - self.origin.x) as f32,
                            (self.monitor.bottom - self.origin.y) as f32,
                        )
                        .unwrap_or_else(|| Rect::from_xywh(0.0, 0.0, self.width.max(1) as f32, self.height.max(1) as f32).expect("positive fallback rect")),
                    },
                );
            }
        }
        if let Some((ref message, started)) = self.blocked_toast {
            let elapsed = time.saturating_sub(started);
            if elapsed < 2000 {
                let mut anim_enabled: BOOL = BOOL(1);
                let _ = SystemParametersInfoW(
                    SPI_GETCLIENTAREAANIMATION,
                    0,
                    Some((&mut anim_enabled as *mut BOOL).cast()),
                    SYSTEM_PARAMETERS_INFO_UPDATE_FLAGS(0),
                );
                let reduced_motion = !anim_enabled.as_bool();
                let (slide_offset, opacity) = if reduced_motion {
                    (0.0_f32, 1.0_f32)
                } else {
                    let enter = (elapsed as f32 / 180.0).clamp(0.0, 1.0);
                    let exit = if elapsed > 1780 {
                        ((2000 - elapsed) as f32 / 220.0).clamp(0.0, 1.0)
                    } else {
                        1.0
                    };
                    ((1.0 - enter) * 14.0 * self.scale, enter.min(exit))
                };
                let banner_w = (336.0 * self.scale).min((self.width as f32 - 12.0).max(120.0));
                let banner_h = 28.0 * self.scale;
                let banner_x = ((self.width as f32 - banner_w) / 2.0).max(4.0);
                let base_y = self
                    .panel_bounds
                    .map(|r| (r.top() - banner_h - 10.0 * self.scale).max(4.0))
                    .unwrap_or(4.0);
                if let Some(banner_rect) =
                    Rect::from_xywh(banner_x, base_y + slide_offset, banner_w, banner_h)
                {
                    crate::hud_paint::draw_blocked_banner(
                        &mut pix,
                        banner_rect,
                        message,
                        self.scale,
                        opacity,
                    );
                }
            }
        }
        Ok(pix)
    }

    pub unsafe fn draw(&mut self) -> Result<()> {
        if self.manual_hidden {
            return Ok(());
        }
        let pix = self.render_frame()?;
        let time = now(self.start);
        let mut origin = self.origin;
        let outside = self
            .skin
            .as_ref()
            .map(|skin| skin.spec.outside)
            .unwrap_or_default();
        let outside = if self.horizontal {
            outside.top + outside.bottom
        } else {
            outside.left + outside.right
        };
        let travel = (self.config.appearance.icon_size as f32
            + self.config.appearance.background_padding as f32 * 2.0
            + self.config.appearance.edge_offset as f32)
            * self.scale
            + outside as f32;
        let slide = (travel * self.hide.value(time)).round() as i32;
        match self.config.edge {
            Edge::Bottom => origin.y += slide,
            Edge::Top => origin.y -= slide,
            Edge::Left => origin.x -= slide,
            Edge::Right => origin.x += slide,
        }
        self.surface.present(self.hwnd, &pix, origin)?;
        if let Some(drag) = &mut self.drag {
            drag.present(self.hwnd, self.scale)?;
        }
        Ok(())
    }

    /// End-of-capture state, evaluated against the freshly presented dock, not its preview.
    pub fn settle_drag_pointer(&mut self, cursor: Option<POINT>, time: u64) {
        let cursor = cursor.filter(|point| self.surface.hit(point.x, point.y));
        self.inside = cursor.is_some();
        self.pointer = cursor.map(|point| {
            (if self.horizontal { point.x } else { point.y }) as f32 - self.rest_start()
        });
        self.hovered = cursor
            .and_then(|point| self.at(point))
            .filter(|index| !matches!(self.config.items[*index].kind, ItemKind::Separator));
        self.zoom
            .retarget(if self.inside { 1.0 } else { 0.0 }, time);
        self.leave_at = time;
        if self.inside && self.hidden {
            self.hidden = false;
            self.hide.retarget(0.0, time);
        }
    }

    pub unsafe fn hover(&mut self, inside: bool) {
        let time = now(self.start);
        if self.inside != inside {
            self.inside = inside;
            self.zoom.retarget(if inside { 1.0 } else { 0.0 }, time);
            if !inside {
                self.leave_at = time;
                self.hovered = None;
            }
            if inside && self.hidden {
                self.hidden = false;
                self.hide.retarget(0.0, time);
            }
            SetTimer(self.hwnd, 1, 16, None);
        }
    }
    pub unsafe fn animate(&mut self) {
        if self.manual_hidden {
            let _ = KillTimer(self.hwnd, 1);
            return;
        }
        if self.drag.is_some()
            && windows::Win32::UI::Input::KeyboardAndMouse::GetAsyncKeyState(
                windows::Win32::UI::Input::KeyboardAndMouse::VK_ESCAPE.0 as i32,
            ) < 0
        {
            crate::input::cancel_drag(self);
            return;
        }
        if crate::input::drag_tick(self) {
            return;
        }
        let time = now(self.start);
        let bounce_duration = if self.config.appearance.activation_effect == 2 {
            1400
        } else {
            650
        };
        if self
            .bounce
            .is_some_and(|(_, start)| time - start > bounce_duration)
        {
            self.bounce = None;
        }
        if self
            .blocked_toast
            .as_ref()
            .is_some_and(|(_, start)| time.saturating_sub(*start) >= 2000)
        {
            self.blocked_toast = None;
        }
        if let Err(e) = self.draw() {
            eprintln!("render: {e}");
        }
        if self.zoom.done(time)
            && self.hide.done(time)
            && self.bounce.is_none()
            && self.blocked_toast.is_none()
            && self.drag.is_none()
            && !self.reflow.active(time)
        {
            let _ = KillTimer(self.hwnd, 1);
            if !self.inside {
                self.pointer = None;
            }
        }
    }
    pub unsafe fn autohide(&mut self) {
        if self.manual_hidden
            || self.popup_active
            || self.pending_action.is_some()
            || !self.config.behavior.autohide
        {
            return;
        }
        let mut cursor = POINT::default();
        let _ = GetCursorPos(&mut cursor);
        let m = self.monitor;
        let on_monitor =
            cursor.x >= m.left && cursor.x < m.right && cursor.y >= m.top && cursor.y < m.bottom;
        let edge = on_monitor
            && match self.config.edge {
                Edge::Bottom => cursor.y >= m.bottom - 2,
                Edge::Top => cursor.y <= m.top + 1,
                Edge::Left => cursor.x <= m.left + 1,
                Edge::Right => cursor.x >= m.right - 2,
            };
        let time = now(self.start);
        if edge {
            self.edge_since.get_or_insert(time);
        } else {
            self.edge_since = None;
        }
        let reveal_ready = self
            .edge_since
            .is_some_and(|start| time - start >= self.config.behavior.popup_delay_ms as u64);
        if self.hidden && edge && reveal_ready {
            self.hidden = false;
            self.leave_at = time;
            self.hide.retarget(0.0, time);
            SetTimer(self.hwnd, 1, 16, None);
        }
        if !self.hidden
            && !self.inside
            && self.drag.is_none()
            && !edge
            && time - self.leave_at > self.config.behavior.autohide_delay_ms as u64
        {
            self.hidden = true;
            self.hide.retarget(1.0, time);
            SetTimer(self.hwnd, 1, 16, None);
        }
    }
    pub unsafe fn refresh_recycle_state(&mut self) {
        let recycle_full = crate::shell::recycle_nonempty();
        if recycle_full != self.recycle_full {
            self.recycle_full = recycle_full;
            // Shell-provided Recycle Bin pixels may change without changing their lookup path.
            self.icons.clear();
            let _ = self.draw();
        }
    }
    pub unsafe fn watch(&mut self) {
        if self.desktop.refresh()
            && self.config.behavior.show_running_indicator
            && !self.manual_hidden
        {
            let _ = self.draw();
        }
        self.tray
            .sync(self.hwnd, self.config.behavior.show_tray_icon);
        self.refresh_recycle_state();
        let count = self.processes.len();
        self.processes.retain(|(_, process)| {
            let mut code = 0;
            let running =
                windows::Win32::System::Threading::GetExitCodeProcess(*process, &mut code).is_ok()
                    && code == 259;
            if !running {
                let _ = CloseHandle(*process);
            }
            running
        });
        if count != self.processes.len() {
            let _ = self.draw();
        }
        if let Some(ev) =
            aegis_gitguard::read_last_block(&aegis_gitguard::default_last_block_path())
        {
            if ev.timestamp_secs > self.last_seen_block_ts {
                self.last_seen_block_ts = ev.timestamp_secs;
                self.blocked_toast = Some((
                    "SHIELD BLOCKED: Pre-push leak prevented (redacted)".into(),
                    now(self.start),
                ));
                if !self.hwnd.0.is_null() {
                    SetTimer(self.hwnd, 1, 16, None);
                    let _ = self.draw();
                }
            }
        }
        let modified = std::fs::metadata(&self.path)
            .and_then(|m| m.modified())
            .ok();
        if modified != self.modified {
            match DockConfig::load(&self.path) {
                Ok(config) => {
                    crate::input::cancel_drag(self);
                    self.reflow.clear();
                    self.saved = config.clone();
                    self.config = config;
                    self.ensure_label_font_loaded();
                    self.alternate_icons = crate::shell::alternate_icons(&self.config);
                    self.modified = modified;
                    self.reposition();
                    let _ = self.draw();
                }
                Err(e) => eprintln!("reload config: {e}"),
            }
        }
    }
    pub fn at(&self, point: POINT) -> Option<usize> {
        self.bounds.iter().position(|r| {
            point.x as f32 >= r.left()
                && (point.x as f32) < r.right()
                && point.y as f32 >= r.top()
                && (point.y as f32) < r.bottom()
        })
    }
    pub unsafe fn toggle_visibility(&mut self) {
        crate::input::cancel_drag(self);
        self.pending_action = None;
        self.manual_hidden = !self.manual_hidden;
        self.inside = false;
        self.hidden = false;
        self.pointer = None;
        self.hovered = None;
        let time = now(self.start);
        self.leave_at = time;
        self.zoom = Tween::new(0.0, 0.0, time, self.config.appearance.zoom_duration_ms);
        self.hide = Tween::new(0.0, 0.0, time, self.config.behavior.autohide_steps);
        if self.manual_hidden {
            if let Some(bar) = &mut self.appbar {
                bar.release();
            }
            let _ = KillTimer(self.hwnd, 1);
            let _ = ShowWindow(self.hwnd, SW_HIDE);
        } else {
            self.reposition();
            let _ = self.draw();
            let _ = ShowWindow(self.hwnd, SW_SHOWNOACTIVATE);
        }
    }
}

impl Drop for App {
    fn drop(&mut self) {
        for (_, process) in &self.processes {
            unsafe {
                let _ = CloseHandle(*process);
            }
        }
    }
}

unsafe extern "system" fn enum_monitor(
    monitor: HMONITOR,
    _: HDC,
    _: *mut RECT,
    data: LPARAM,
) -> BOOL {
    let monitors = &mut *(data.0 as *mut Vec<(HMONITOR, MONITORINFO)>);
    let mut info = MONITORINFO {
        cbSize: std::mem::size_of::<MONITORINFO>() as u32,
        ..Default::default()
    };
    if GetMonitorInfoW(monitor, &mut info).as_bool() {
        monitors.push((monitor, info));
    }
    BOOL(1)
}

#[cfg(test)]
mod drag_render_tests {
    use super::*;
    use tiny_skia::Point;

    #[test]
    fn undo_adopts_committed_base_before_followup_save() {
        let root = std::env::temp_dir().join(format!(
            "aegis-undo-adoption-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let path = root.join("config.toml");
        let mut config = DockConfig::default();
        let id = config.add_item(
            DockItem {
                label: "restore me".into(),
                ..Default::default()
            },
            None,
        );
        config.save(&path).unwrap();
        let mut app = App::new(config, path.clone());
        assert!(app.delete_item(id));
        DockConfig::update(&path, |latest| {
            latest.appearance.centre_offset = 23;
            latest.add_item(
                DockItem {
                    label: "remote addition".into(),
                    ..Default::default()
                },
                None,
            );
        })
        .unwrap();
        assert!(app.restore_item());
        app.config.appearance.spacing = 17;
        app.save();
        let saved = DockConfig::load(&path).unwrap();
        assert_eq!(saved.items.len(), 2);
        assert!(saved.items.iter().any(|item| item.label == "restore me"));
        assert!(saved
            .items
            .iter()
            .any(|item| item.label == "remote addition"));
        assert_eq!(saved.appearance.centre_offset, 23);
        assert_eq!(saved.appearance.spacing, 17);
        drop(app);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn drop_or_cancel_outside_clears_captured_hover_pointer_and_zoom() {
        let mut app = App::new(DockConfig::default(), PathBuf::new());
        app.width = 100;
        app.height = 100;
        app.surface = Surface {
            width: 100,
            height: 100,
            alpha: vec![255; 10_000],
        };
        for cursor in [
            Some(POINT { x: -20, y: 50 }),
            Some(POINT { x: 100, y: 50 }),
            None,
        ] {
            app.inside = true;
            app.pointer = Some(42.0);
            app.hovered = Some(0);
            app.zoom = Tween::new(1.0, 1.0, 0, 200);
            app.settle_drag_pointer(cursor, 500);
            assert!(!app.inside);
            assert_eq!(app.pointer, None);
            assert_eq!(app.hovered, None);
            assert_eq!(app.leave_at, 500);
            assert_eq!(app.zoom.value(700), 0.0);
        }
        app.settle_drag_pointer(Some(POINT { x: 80, y: 20 }), 800);
        assert!(app.inside);
        assert!(app.pointer.is_some());
    }

    #[test]
    fn recycle_icons_follow_contents_without_affecting_other_shortcuts() {
        let mut app = App::new(DockConfig::default(), PathBuf::new());
        for target in [
            "shell:RecycleBinFolder",
            "[RecycleBin]",
            "::{645FF040-5081-101B-9F08-00AA002F954E}",
        ] {
            let mut item = DockItem {
                kind: ItemKind::Shortcut {
                    target: target.into(),
                    args: String::new(),
                    workdir: String::new(),
                },
                icon: Some("empty.ico".into()),
                icon_index: 3,
                icon_full: Some("full.dll".into()),
                icon_full_index: -5,
                ..Default::default()
            };
            app.recycle_full = false;
            assert_eq!(app.icon_source(&item), ("empty.ico".into(), 3, true));
            app.recycle_full = true;
            assert_eq!(app.icon_source(&item), ("full.dll".into(), -5, true));
            item.kind = ItemKind::Shortcut {
                target: "example.exe".into(),
                args: String::new(),
                workdir: String::new(),
            };
            assert_eq!(app.icon_source(&item), ("empty.ico".into(), 3, true));
            item.kind = ItemKind::Shortcut {
                target: target.into(),
                args: String::new(),
                workdir: String::new(),
            };
            item.icon_full = None;
            assert_eq!(app.icon_source(&item), ("empty.ico".into(), 3, true));
            item.icon = None;
            assert_eq!(
                app.icon_source(&item),
                ("shell:RecycleBinFolder".into(), 3, false)
            );
        }
    }

    #[test]
    fn preview_maps_stable_ids_on_all_edges_and_cancel_restores_exact_layout() {
        for edge in [Edge::Bottom, Edge::Top, Edge::Left, Edge::Right] {
            for scale in [1.0, 1.25, 2.0] {
                let config = DockConfig {
                    edge,
                    items: (1..=3)
                        .map(|id| DockItem {
                            id,
                            icon: Some("missing-synthetic-icon.png".into()),
                            ..Default::default()
                        })
                        .collect(),
                    ..Default::default()
                };
                let mut app = App::new(config, PathBuf::new());
                app.config.appearance.show_labels = false;
                app.scale = scale;
                app.horizontal = matches!(edge, Edge::Bottom | Edge::Top);
                app.monitor = RECT {
                    left: 0,
                    top: 0,
                    right: 1920,
                    bottom: 1080,
                };
                (app.width, app.height) = if app.horizontal {
                    (1024, 260)
                } else {
                    (260, 1024)
                };
                app.origin = match edge {
                    Edge::Bottom => POINT { x: 448, y: 820 },
                    Edge::Top => POINT { x: 448, y: 0 },
                    Edge::Left => POINT { x: 0, y: 28 },
                    Edge::Right => POINT { x: 1660, y: 28 },
                };
                unsafe {
                    app.render_frame().unwrap();
                }
                let baseline = app.bounds.clone();
                let original = app.config.clone();
                let screen = |r: Rect| {
                    Rect::from_xywh(
                        r.x() + app.origin.x as f32,
                        r.y() + app.origin.y as f32,
                        r.width(),
                        r.height(),
                    )
                    .unwrap()
                };
                let slots: Vec<_> = app
                    .config
                    .items
                    .iter()
                    .zip(&baseline)
                    .map(|(item, r)| (item.id, screen(*r)))
                    .collect();
                let item = slots[1].1;
                let center =
                    |r: Rect| Point::from_xy(r.x() + r.width() / 2.0, r.y() + r.height() / 2.0);
                let mut gesture = crate::drag::Gesture::new(
                    2,
                    center(item),
                    item,
                    slots.clone(),
                    scale,
                    app.horizontal,
                );
                gesture.update(center(slots[2].1));
                assert!(gesture.moved && gesture.near);
                assert_eq!(gesture.destination, 2);
                app.drag = Some(crate::drag::Drag::new(
                    gesture,
                    Pixmap::new(item.width() as u32, item.height() as u32).unwrap(),
                ));
                unsafe {
                    app.render_frame().unwrap();
                }
                let axis = |r: Rect| if app.horizontal { r.x() } else { r.y() };
                assert!(axis(app.bounds[1]) > axis(app.bounds[2]));
                assert_eq!(app.config, original);
                app.drag
                    .as_mut()
                    .unwrap()
                    .gesture
                    .update(Point::from_xy(-500.0, -500.0));
                unsafe {
                    app.render_frame().unwrap();
                }
                assert_eq!(app.config, original);
                unsafe {
                    crate::input::cancel_drag(&mut app);
                    assert!(!crate::input::drag_tick(&mut app));
                }
                assert!(app.drag.is_none());
                assert_eq!(app.config, original);
                unsafe {
                    app.render_frame().unwrap();
                }
                assert_eq!(app.bounds, baseline);
            }
        }
    }
}
