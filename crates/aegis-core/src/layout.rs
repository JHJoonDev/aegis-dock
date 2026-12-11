//! One-dimensional fisheye geometry shared by horizontal and vertical docks.

use crate::config::Appearance;
use serde::{Deserialize, Serialize};

/// Sizes in physical pixels, independently of screen orientation.
/// Derive with `LayoutParams::from(&appearance)` to honor its separator ratio.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct LayoutParams {
    /// Resting icon extent.
    pub icon_size: f32,
    /// Maximum zoomed icon extent.
    pub zoom_size: f32,
    /// Influence radius measured in resting icon pitches.
    pub zoom_width: f32,
    /// Empty space between adjacent items.
    pub spacing: f32,
    /// Fixed separator extent; separators do not zoom.
    pub separator_size: f32,
}

impl Default for LayoutParams {
    fn default() -> Self {
        Self::from(&Appearance::default())
    }
}

/// Derive axis geometry; background padding belongs to the renderer's outer bounds.
impl From<&Appearance> for LayoutParams {
    fn from(appearance: &Appearance) -> Self {
        Self {
            icon_size: appearance.icon_size as f32,
            zoom_size: appearance.zoom_size as f32,
            zoom_width: appearance.zoom_width,
            spacing: appearance.spacing as f32,
            separator_size: appearance.icon_size as f32
                * finite(appearance.separator_ratio, 0.5).clamp(0.1, 1.0),
        }
    }
}

/// The center and extent of an item along the dock axis.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct ItemSlot {
    /// Center coordinate relative to the resting dock start.
    pub center: f32,
    /// Extent along the dock axis.
    pub size: f32,
}

fn finite(value: f32, fallback: f32) -> f32 {
    if value.is_finite() {
        value
    } else {
        fallback
    }
}

impl LayoutParams {
    fn normalized(&self) -> Self {
        // Logical limits belong to Appearance::validate; these sizes already
        // include the caller's DPI scale and must retain their physical extent.
        let icon_size = finite(self.icon_size, 48.0).max(1.0);
        Self {
            icon_size,
            zoom_size: finite(self.zoom_size, 96.0).max(icon_size),
            zoom_width: finite(self.zoom_width, 3.0).clamp(1.0, 10.0),
            spacing: finite(self.spacing, 0.0).max(0.0),
            separator_size: finite(self.separator_size, icon_size * 0.5).max(1.0),
        }
    }
}

/// Compute packed slots using a cosine falloff around resting item centers.
///
/// `kinds[i]` is true for a separator. `cursor` is relative to the resting
/// start; `None` or zero `zoom` returns resting geometry. Zoom is clamped to
/// `[0, 1]`. Nonfinite cursor coordinates are treated as no hover.
///
/// Growth pushes neighbors outwards on both sides of the cursor. We anchor
/// the cursor's fractional location within its resting item (or gap), so
/// hovering an icon's center makes that icon grow symmetrically. Influence
/// uses resting positions to avoid feedback or jumps as sizes change.
pub fn compute(
    params: &LayoutParams,
    kinds: &[bool],
    cursor: Option<f32>,
    zoom: f32,
) -> Vec<ItemSlot> {
    let p = params.normalized();
    let cursor = cursor.filter(|value| value.is_finite());
    let zoom = finite(zoom, 0.0).clamp(0.0, 1.0);
    let mut slots = Vec::with_capacity(kinds.len());
    let mut resting_start = 0.0;
    let mut expanded_start = 0.0;
    let mut growth_before_cursor = 0.0;
    for &separator in kinds {
        let base = if separator {
            p.separator_size
        } else {
            p.icon_size
        };
        let resting_center = resting_start + base / 2.0;
        let influence = if let Some(cursor) = cursor {
            let distance =
                (resting_center - cursor).abs() / ((p.icon_size + p.spacing) * p.zoom_width);
            if !separator && distance < 1.0 {
                (1.0 + (std::f32::consts::PI * distance).cos()) / 2.0
            } else {
                0.0
            }
        } else {
            0.0
        };
        let growth = (p.zoom_size - base) * influence * zoom;
        let size = base + growth;
        slots.push(ItemSlot {
            center: expanded_start + size / 2.0,
            size,
        });
        if let Some(cursor) = cursor {
            growth_before_cursor += growth * ((cursor - resting_start) / base).clamp(0.0, 1.0);
        }
        resting_start += base + p.spacing;
        expanded_start += size + p.spacing;
    }
    for slot in &mut slots {
        slot.center -= growth_before_cursor;
    }
    slots
}

/// Return total resting extent, without leading or trailing spacing.
pub fn resting_length(params: &LayoutParams, kinds: &[bool]) -> f32 {
    let p = params.normalized();
    kinds
        .iter()
        .map(|separator| {
            if *separator {
                p.separator_size
            } else {
                p.icon_size
            }
        })
        .sum::<f32>()
        + p.spacing * kinds.len().saturating_sub(1) as f32
}

/// Find the item containing `pos`; gaps and nonfinite coordinates return `None`.
///
/// Bounds are half-open, so adjacent items have unambiguous shared edges.
pub fn hit_test(slots: &[ItemSlot], pos: f32) -> Option<usize> {
    if !pos.is_finite() {
        return None;
    }
    slots.iter().position(|slot| {
        pos >= slot.center - slot.size / 2.0 && pos < slot.center + slot.size / 2.0
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resting_and_empty_layouts() {
        let params = LayoutParams::default();
        assert!(compute(&params, &[], Some(0.0), 1.0).is_empty());
        assert_eq!(resting_length(&params, &[]), 0.0);
        let kinds = [false, true, false];
        let resting = compute(&params, &kinds, None, 1.0);
        assert_eq!(resting, compute(&params, &kinds, Some(12.0), 0.0));
        assert_eq!(
            resting[0],
            ItemSlot {
                center: 24.0,
                size: 48.0
            }
        );
        assert_eq!(resting[1].size, 24.0);
        assert_eq!(resting_length(&params, &kinds), 120.0);
    }

    #[test]
    fn zoomed_center_is_anchored_and_symmetric() {
        let p = LayoutParams::default();
        let slots = compute(&p, &[false; 3], Some(72.0), 1.0);
        assert!((slots[1].center - 72.0).abs() < 0.001);
        assert_eq!(slots[1].size, 96.0);
        assert!(((slots[0].center + slots[2].center) / 2.0 - 72.0).abs() < 0.001);
    }

    #[test]
    fn geometry_properties_across_patterns_and_cursor_positions() {
        for mask in 0..32 {
            let kinds: Vec<_> = (0..5).map(|i| mask & (1 << i) != 0).collect();
            for spacing in [0.0, 6.0, 24.0] {
                let p = LayoutParams {
                    spacing,
                    ..LayoutParams::default()
                };
                for step in -20..350 {
                    let cursor = step as f32;
                    for zoom in [0.0, 0.25, 1.0] {
                        let slots = compute(&p, &kinds, Some(cursor), zoom);
                        let next = compute(&p, &kinds, Some(cursor + 0.001), zoom);
                        for (i, slot) in slots.iter().enumerate() {
                            assert!(slot.size <= p.zoom_size);
                            assert_eq!(hit_test(&slots, slot.center), Some(i));
                            if kinds[i] {
                                assert_eq!(slot.size, p.separator_size);
                            }
                            assert!((slot.center - next[i].center).abs() < 0.01);
                            assert!((slot.size - next[i].size).abs() < 0.01);
                            if i > 0 {
                                let prev = &slots[i - 1];
                                assert!(prev.center < slot.center);
                                assert!(
                                    prev.center + prev.size / 2.0
                                        <= slot.center - slot.size / 2.0 + 0.001
                                );
                            }
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn hit_test_rejects_gaps_and_nonfinite_inputs() {
        let p = LayoutParams {
            spacing: 6.0,
            ..LayoutParams::default()
        };
        let slots = compute(&p, &[false, false], None, 1.0);
        assert_eq!(hit_test(&slots, -1.0), None);
        assert_eq!(hit_test(&slots, 48.0), None);
        assert_eq!(hit_test(&slots, 51.0), None);
        assert_eq!(hit_test(&slots, 54.0), Some(1));
        assert_eq!(hit_test(&slots, f32::NAN), None);
        assert_eq!(slots, compute(&p, &[false, false], Some(f32::NAN), 1.0));
    }

    #[test]
    fn appearance_derivation_honors_separator_ratio() {
        let appearance = Appearance {
            icon_size: 80,
            separator_ratio: 0.75,
            ..Appearance::default()
        };
        let params = LayoutParams::from(&appearance);
        assert_eq!(params.spacing, 0.0);
        assert_eq!(params.separator_size, 60.0);
        let slots = compute(&params, &[false, true, false], Some(100.0), 1.0);
        assert_eq!(slots[1].size, 60.0);
        assert_eq!(resting_length(&params, &[false, true, false]), 220.0);
        assert_eq!(
            LayoutParams::default(),
            LayoutParams::from(&Appearance::default())
        );
    }

    #[test]
    fn physical_dpi_extents_are_not_clamped_to_logical_limits() {
        for scale in [1.0, 1.5, 2.0, 3.0] {
            let params = LayoutParams {
                icon_size: 256.0 * scale,
                zoom_size: 512.0 * scale,
                spacing: 256.0 * scale,
                separator_size: 128.0 * scale,
                ..LayoutParams::default()
            };
            let slots = compute(&params, &[false, true, false], None, 0.0);
            assert_eq!(slots[0].size, 256.0 * scale);
            assert_eq!(slots[1].size, 128.0 * scale);
            assert_eq!(
                resting_length(&params, &[false, true, false]),
                (256.0 * 2.0 + 128.0 + 256.0 * 2.0) * scale
            );
            assert_eq!(
                compute(&params, &[false], Some(128.0 * scale), 1.0)[0].size,
                512.0 * scale
            );
        }
    }
}
