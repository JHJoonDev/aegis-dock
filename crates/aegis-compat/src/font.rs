/// Signed device font height matching RocketDock's `-MulDiv(raw_size, dpi, 72)`.
/// MulDiv rounds to the nearest integer, with halfway values away from zero.
/// Returns None for invalid DPI or an overflowing signed height.
pub fn rocketdock_font_height(raw_size: i32, dpi: u32) -> Option<i32> {
    if dpi == 0 {
        return None;
    }
    let product = i64::from(raw_size) * i64::from(dpi);
    let magnitude = (product.unsigned_abs() + 36) / 72;
    let signed = if product < 0 {
        i128::from(magnitude)
    } else {
        -i128::from(magnitude)
    };
    i32::try_from(signed).ok()
}

pub(crate) fn logical_font_size(raw_size: i32) -> Option<f32> {
    // The source is DPI-unaware: round its point height at 96 DPI first, then
    // let our renderer scale this canonical logical-pixel size for the monitor.
    if raw_size == 0 {
        return None;
    }
    rocketdock_font_height(raw_size, 96).map(|height| height.unsigned_abs() as f32)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn signed_point_height_matches_muldiv_at_multiple_dpis() {
        for (dpi, expected) in [(48, 9), (96, 17), (120, 22), (144, 26), (192, 35)] {
            assert_eq!(rocketdock_font_height(-13, dpi), Some(expected));
            assert_eq!(rocketdock_font_height(13, dpi), Some(-expected));
        }
        assert_eq!(rocketdock_font_height(0, 96), Some(0));
        assert_eq!(rocketdock_font_height(-13, 0), None);
        assert_eq!(rocketdock_font_height(i32::MAX, u32::MAX), None);
        assert_eq!(logical_font_size(0), None);
        assert_eq!(logical_font_size(-13), Some(17.0));
        assert_eq!(logical_font_size(13), Some(17.0));
    }
}
