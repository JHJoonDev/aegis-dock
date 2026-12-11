use aegis_core::layout::{self, ItemSlot, LayoutParams};

/// Integral displacement keeps neighboring intervals contiguous and anchors the pointer.
/// Formula source: docs/analysis/04-rendering.md; continuous integration avoids DPI-dependent steps.
pub fn compute(
    p: &LayoutParams,
    kinds: &[bool],
    cursor: Option<f32>,
    zoom: f32,
    effect: u32,
) -> Vec<ItemSlot> {
    let (logical, scale) = core_params(p);
    let rest: Vec<_> = layout::compute(&logical, kinds, None, 0.0)
        .into_iter()
        .map(|slot| ItemSlot {
            center: slot.center * scale,
            size: slot.size * scale,
        })
        .collect();
    let Some(cursor) = cursor else {
        return rest;
    };
    if effect == 0 || zoom <= 0.0 {
        return rest;
    }
    let amplitude = (p.zoom_size - p.icon_size) * zoom.clamp(0.0, 1.0);
    let width = (p.zoom_width * p.icon_size).max(1.0);
    let area = |x| integral(x - cursor, width, amplitude, p.icon_size, effect);
    let anchor = area(cursor);
    rest.into_iter()
        .map(|slot| {
            let left = slot.center - slot.size / 2.0;
            let right = slot.center + slot.size / 2.0;
            let start = left + area(left) - anchor;
            let size = slot.size + area(right) - area(left);
            ItemSlot {
                center: start + size / 2.0,
                size,
            }
        })
        .collect()
}

pub fn resting_length(p: &LayoutParams, kinds: &[bool]) -> f32 {
    let (logical, scale) = core_params(p);
    layout::resting_length(&logical, kinds) * scale
}

fn core_params(p: &LayoutParams) -> (LayoutParams, f32) {
    let scale = (p.icon_size / 256.0)
        .max(p.zoom_size / 512.0)
        .max(p.spacing / 256.0)
        .max(1.0);
    (
        LayoutParams {
            icon_size: p.icon_size / scale,
            zoom_size: p.zoom_size / scale,
            zoom_width: p.zoom_width,
            spacing: p.spacing / scale,
            separator_size: p.separator_size / scale,
        },
        scale,
    )
}

fn integral(distance: f32, width: f32, amplitude: f32, size: f32, effect: u32) -> f32 {
    let factor = amplitude / size.max(1.0);
    if effect == 3 {
        return distance * factor;
    }
    let x = distance.clamp(-width / 2.0, width / 2.0);
    let cosine_area = |a: f32, b: f32| {
        width / std::f32::consts::PI
            * ((std::f32::consts::PI * b / width).sin() - (std::f32::consts::PI * a / width).sin())
    };
    if effect != 2 {
        return factor * cosine_area(-width / 2.0, x);
    }
    let shoulder = width / 3.0;
    let mut area = 2.0 * cosine_area(-width / 2.0, x.min(-shoulder));
    if x > -shoulder {
        area += x.min(shoulder) + shoulder;
    }
    if x > shoulder {
        area += 2.0 * cosine_area(shoulder, x);
    }
    area * factor
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rest_and_disabled_effect_keep_exact_core_slots() {
        let p = LayoutParams::default();
        let kinds = [false, true, false];
        assert_eq!(
            compute(&p, &kinds, None, 1.0, 1),
            layout::compute(&p, &kinds, None, 0.0)
        );
        assert_eq!(
            compute(&p, &kinds, Some(24.0), 1.0, 0),
            layout::compute(&p, &kinds, None, 0.0)
        );
    }
    #[test]
    fn effects_keep_intervals_contiguous_and_center_anchored() {
        let p = LayoutParams {
            spacing: 0.0,
            ..Default::default()
        };
        for effect in [1, 2, 3] {
            let slots = compute(&p, &[false; 5], Some(120.0), 1.0, effect);
            assert!((slots[2].center - 120.0).abs() < 0.001);
            for pair in slots.windows(2) {
                assert!(
                    (pair[0].center + pair[0].size / 2.0 - (pair[1].center - pair[1].size / 2.0))
                        .abs()
                        < 0.001
                );
            }
            assert!(slots
                .iter()
                .all(|slot| slot.size <= p.zoom_size + 0.001 && slot.size >= p.icon_size - 0.001));
        }
    }
    #[test]
    fn physical_dpi_sizes_are_not_clamped_by_the_core_logical_limits() {
        let p = LayoutParams {
            icon_size: 512.0,
            zoom_size: 1024.0,
            separator_size: 256.0,
            spacing: 12.0,
            ..Default::default()
        };
        let slots = compute(&p, &[false, true, false], None, 0.0, 1);
        assert_eq!(slots[0].size, 512.0);
        assert_eq!(slots[1].size, 256.0);
        assert_eq!(resting_length(&p, &[false, true, false]), 1304.0);
    }
}
