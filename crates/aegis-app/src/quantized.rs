//! Independent geometry model from docs/analysis/04-rendering.md (no original code).
use aegis_core::{
    config::{DockConfig, Edge, Insets, ItemKind},
    layout::{self, LayoutParams},
};
use tiny_skia::Rect;

pub struct Params<'a> {
    pub config: &'a DockConfig,
    pub monitor: Rect,
    pub scale: f32,
    pub cursor: Option<f32>,
    pub zoom: f32,
    pub outside: Insets,
    pub separator_native: (f32, f32),
}
pub struct Frame {
    pub items: Vec<Rect>,
    pub separators: Vec<Option<Rect>>,
    pub panel: Option<Rect>,
    pub baseline: f32,
}

/// Quantize logical bitmap x/y/width/height independently before physical projection.
fn bitmap(rect: Rect, scale: f32) -> Rect {
    physical(
        rect.left().trunc(),
        rect.top().trunc(),
        rect.width().trunc().max(1.0),
        rect.height().trunc().max(1.0),
        scale,
    )
}
fn physical(x: f32, y: f32, w: f32, h: f32, scale: f32) -> Rect {
    let pixel = |value: f32| (value as f64 * scale as f64 + 0.5).floor() as f32;
    Rect::from_xywh(pixel(x), pixel(y), pixel(w).max(1.0), pixel(h).max(1.0)).unwrap()
}

pub fn compute(p: Params<'_>) -> Frame {
    let a = &p.config.appearance;
    let edge = p.config.edge;
    let horizontal = matches!(edge, Edge::Bottom | Edge::Top);
    let s = a.icon_size as f32;
    let pad = a.background_padding as f32;
    let native_axis = if horizontal {
        p.separator_native.0
    } else {
        p.separator_native.1
    };
    let params = LayoutParams {
        icon_size: s,
        zoom_size: a.zoom_size as f32,
        zoom_width: a.zoom_width,
        spacing: a.spacing as f32,
        separator_size: (s * a.separator_ratio).max(native_axis),
    };
    let kinds: Vec<_> = p
        .config
        .items
        .iter()
        .map(|item| matches!(item.kind, ItemKind::Separator))
        .collect();
    let slots = layout::compute(&params, &kinds, None, 0.0);
    let length = layout::resting_length(&params, &kinds);
    let (axis_start, axis_end, cross_start, cross_end) = if horizontal {
        (
            p.monitor.left(),
            p.monitor.right(),
            p.monitor.top(),
            p.monitor.bottom(),
        )
    } else {
        (
            p.monitor.top(),
            p.monitor.bottom(),
            p.monitor.left(),
            p.monitor.right(),
        )
    };
    let axis_start = axis_start / p.scale;
    let axis_end = axis_end / p.scale;
    let start = ((axis_start + axis_end) / 2.0).trunc() - (length / 2.0).trunc()
        + a.centre_offset as f32
        + a.centre_offset_percent / 100.0 * (axis_end - axis_start - length) / 2.0;
    let baseline = if matches!(edge, Edge::Bottom | Edge::Right) {
        cross_end / p.scale - a.edge_offset as f32 - pad
    } else {
        cross_start / p.scale + a.edge_offset as f32 + pad
    };
    let rest: Vec<_> = slots
        .iter()
        .map(|slot| {
            let left = (start as f64 + (slot.center - slot.size / 2.0) as f64) as f32;
            (left, (left as f64 + slot.size as f64) as f32, slot.size)
        })
        .collect();
    let scan_left = rest.first().map(|r| r.0.trunc() as i32).unwrap_or(0);
    let scan_right = rest.last().map(|r| r.1.trunc() as i32).unwrap_or(0);
    let cursor = p.cursor.map(|value| (value / p.scale).trunc());
    let amplitude = ((a.zoom_size as f32 - s) as f64 * p.zoom.clamp(0.0, 1.0) as f64) as f32;
    let width = (a.zoom_width as f64 * s as f64) as f32;
    let mut gains = Vec::new();
    if let Some(cursor) = cursor.filter(|_| amplitude > 0.0 && a.hover_effect != 0) {
        let first = if a.hover_effect == 3 {
            scan_left
        } else {
            scan_left.max((cursor - width / 2.0).ceil() as i32)
        };
        let last = if a.hover_effect == 3 {
            scan_right
        } else {
            scan_right.min((cursor + width / 2.0).floor() as i32)
        };
        for x in first..=last {
            let d = (x as f64 - cursor as f64) as f32;
            let u = (d as f64 + width as f64 / 2.0) as f32;
            let gain = if a.hover_effect == 3 {
                amplitude
            } else if d.abs() < width / 2.0 {
                let bubble = (amplitude as f64
                    * (std::f64::consts::PI * u as f64 / width as f64).sin())
                    as f32;
                if a.hover_effect == 2 {
                    (bubble * 2.0).min(amplitude)
                } else {
                    bubble
                }
            } else {
                0.0
            };
            let g = (gain as f64 / s as f64) as f32;
            if g != 0.0 {
                gains.push((x as f32, g));
            }
        }
    }
    let mut float_rects = Vec::with_capacity(rest.len());
    let mut items = Vec::with_capacity(rest.len());
    let mut separators = Vec::with_capacity(rest.len());
    for (index, &(left, right, base_slot)) in rest.iter().enumerate() {
        let mut l = left;
        let mut size = base_slot;
        for &(x, g) in &gains {
            // Preserve both stores even when the two operations nearly cancel.
            if x < cursor.unwrap() {
                l = (l as f64 - g as f64) as f32;
            }
            if x < left {
                l = (l as f64 + g as f64) as f32;
            } else if x < right {
                size = (size as f64 + g as f64) as f32;
            }
        }
        let r = (l as f64 + size.max(base_slot) as f64) as f32;
        let cross_end = (baseline as f64 + size.max(s) as f64) as f32;
        let shift = if matches!(edge, Edge::Bottom | Edge::Right) {
            if kinds[index] {
                -s
            } else {
                -(cross_end - baseline).trunc()
            }
        } else {
            0.0
        };
        let t = (baseline as f64 + shift as f64) as f32;
        let b = (cross_end as f64 + shift as f64) as f32;
        let rect = if horizontal {
            Rect::from_ltrb(l, t, r, b)
        } else {
            Rect::from_ltrb(t, l, b, r)
        }
        .unwrap();
        float_rects.push(rect);
        items.push(bitmap(rect, p.scale));
        let separator = if kinds[index] {
            let logical = if horizontal {
                // Native separator is centered in the already quantized item bitmap.
                let x = l.trunc() + (((r - l).trunc() - p.separator_native.0) / 2.0).trunc();
                Rect::from_xywh(
                    x,
                    if edge == Edge::Bottom {
                        baseline - s - pad
                    } else {
                        baseline - pad
                    },
                    p.separator_native.0,
                    s + pad * 2.0,
                )
                .unwrap()
            } else {
                let y = l.trunc() + (((r - l).trunc() - p.separator_native.1) / 2.0).trunc();
                Rect::from_xywh(
                    if edge == Edge::Right {
                        baseline - s - pad
                    } else {
                        baseline - pad
                    },
                    y,
                    s + pad * 2.0,
                    p.separator_native.1,
                )
                .unwrap()
            };
            Some(bitmap(logical, p.scale))
        } else {
            None
        };
        separators.push(separator);
    }
    let panel = if float_rects.is_empty() {
        None
    } else {
        let low = float_rects
            .iter()
            .map(|r| {
                if horizontal {
                    r.left().trunc()
                } else {
                    r.top().trunc()
                }
            })
            .fold(f32::INFINITY, f32::min);
        let high = float_rects
            .iter()
            .map(|r| {
                if horizontal {
                    r.right().trunc()
                } else {
                    r.bottom().trunc()
                }
            })
            .fold(f32::NEG_INFINITY, f32::max);
        let cross = if matches!(edge, Edge::Bottom | Edge::Right) {
            baseline - s
        } else {
            baseline
        };
        let (l, t, r, b) = if horizontal {
            (
                low - pad - p.outside.left as f32,
                cross - pad - p.outside.top as f32,
                high + pad + p.outside.right as f32,
                cross + s + pad + p.outside.bottom as f32,
            )
        } else {
            (
                cross - pad - p.outside.left as f32,
                low - pad - p.outside.top as f32,
                cross + s + pad + p.outside.right as f32,
                high + pad + p.outside.bottom as f32,
            )
        };
        Some(physical(
            l.trunc(),
            t.trunc(),
            (r - l).trunc(),
            (b - t).trunc(),
            p.scale,
        ))
    };
    Frame {
        items,
        separators,
        panel,
        baseline: baseline * p.scale,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aegis_core::config::{DockItem, ItemKind};
    fn fixture(cursor: f32) -> Frame {
        let mut config = DockConfig::default();
        config.appearance.icon_size = 64;
        config.appearance.zoom_size = 128;
        config.appearance.zoom_width = 4.0;
        config.appearance.spacing = 0;
        config.appearance.edge_offset = 39;
        config.appearance.hover_effect = 1;
        config.items = (0..24)
            .map(|i| DockItem {
                id: i + 1,
                kind: if [3, 6, 9, 14, 20].contains(&i) {
                    ItemKind::Separator
                } else {
                    ItemKind::default()
                },
                ..Default::default()
            })
            .collect();
        compute(Params {
            config: &config,
            monitor: Rect::from_xywh(0.0, 0.0, 2560.0, 1440.0).unwrap(),
            scale: 1.25,
            cursor: Some(cursor),
            zoom: 1.0,
            outside: Insets {
                left: 20,
                top: 13,
                right: 23,
                bottom: 10,
            },
            separator_native: (1.0, 59.0),
        })
    }
    #[test]
    fn measured_f115_uses_truncated_height_and_independent_bitmap_size() {
        let frame = fixture(442.0);
        assert_eq!(
            frame.separators[3],
            Some(Rect::from_xywh(780.0, 1296.0, 1.0, 95.0).unwrap())
        );
        assert_eq!(
            frame.items[2],
            Rect::from_xywh(680.0, 1303.0, 81.0, 81.0).unwrap()
        );
        assert_eq!(
            frame.panel,
            Some(Rect::from_xywh(366.0, 1280.0, 1911.0, 124.0).unwrap())
        );
    }
    #[test]
    fn measured_f190_and_f30_panel_union_and_float_cancellation_match() {
        let frame = fixture(477.0);
        assert_eq!(
            frame.items[0],
            Rect::from_xywh(366.0, 1228.0, 156.0, 156.0).unwrap()
        );
        assert_eq!(
            frame.panel,
            Some(Rect::from_xywh(334.0, 1280.0, 1944.0, 124.0).unwrap())
        );
        let frame = fixture(1558.0);
        assert_eq!(
            frame.separators[14],
            Some(Rect::from_xywh(1346.0, 1296.0, 1.0, 95.0).unwrap())
        );
        assert_eq!(
            frame.items[0],
            Rect::from_xywh(319.0, 1304.0, 79.0, 80.0).unwrap()
        );
        assert_eq!(
            frame.panel,
            Some(Rect::from_xywh(286.0, 1280.0, 1991.0, 124.0).unwrap())
        );
    }
}
