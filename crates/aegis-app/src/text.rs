use crate::graphics::Dib;
use aegis_core::config::{Edge, LabelStyle};
use tiny_skia::{Pixmap, PixmapPaint, Rect, Transform};
use windows::{
    core::*,
    Win32::{Foundation::*, Graphics::Gdi::*},
};

pub struct Placement {
    pub icon: Rect,
    pub peak: f32,
    pub edge: Edge,
    pub scale: f32,
    pub monitor: Rect,
}
impl Placement {
    fn at(&self, width: i32, height: i32) -> (i32, i32) {
        let r = self.icon;
        let gap = 8.0 * self.scale;
        let w = width as f32;
        let h = height as f32;
        let (x, y) = match self.edge {
            Edge::Bottom => (
                r.x() + r.width() / 2.0 - w / 2.0,
                r.bottom() - self.peak - h - gap,
            ),
            Edge::Top => (r.x() + r.width() / 2.0 - w / 2.0, r.top() + self.peak + gap),
            Edge::Left => (
                r.left() + self.peak + gap,
                r.y() + r.height() / 2.0 - h / 2.0,
            ),
            Edge::Right => (
                r.right() - self.peak - w - gap,
                r.y() + r.height() / 2.0 - h / 2.0,
            ),
        };
        (
            x.clamp(
                self.monitor.left(),
                (self.monitor.right() - w).max(self.monitor.left()),
            )
            .round() as i32,
            y.clamp(
                self.monitor.top(),
                (self.monitor.bottom() - h).max(self.monitor.top()),
            )
            .round() as i32,
        )
    }
}

/// GDI supplies antialiased glyph coverage; alpha layers preserve translucent outlines and shadows.
pub unsafe fn label(
    pix: &mut Pixmap,
    text: &str,
    style: &LabelStyle,
    placement: Placement,
) -> Option<Rect> {
    let scale = placement.scale;
    // LabelStyle.size is canonical logical pixels; compat handles raw point conversion.
    let em = style.size;
    let height = (em * scale * 1.8).ceil() as i32 + 12;
    let width =
        ((text.encode_utf16().count() as f32 * em * scale).ceil() as i32 + 16).clamp(1, 4096);
    let Ok(mut dib) = Dib::new(width, height) else {
        return None;
    };
    dib.bytes().fill(0);
    let face = crate::shell::wide(&resolve_family(&style.font));
    let font = CreateFontW(
        font_height(em, scale),
        0,
        0,
        0,
        if style.bold {
            FW_BOLD.0 as i32
        } else {
            FW_NORMAL.0 as i32
        },
        style.italic as u32,
        0,
        0,
        DEFAULT_CHARSET.0 as u32,
        0,
        0,
        ANTIALIASED_QUALITY.0 as u32,
        0,
        PCWSTR(face.as_ptr()),
    );
    let old = SelectObject(dib.dc, font);
    SetBkMode(dib.dc, TRANSPARENT);
    SetTextColor(dib.dc, COLORREF(0xffffff));
    let mut text: Vec<u16> = text.encode_utf16().collect();
    let mut rect = RECT {
        left: 5,
        top: 5,
        right: width - 5,
        bottom: height - 5,
    };
    DrawTextW(
        dib.dc,
        &mut text,
        &mut rect,
        DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX,
    );
    SelectObject(dib.dc, old);
    let _ = DeleteObject(font);
    let original: Vec<u8> = dib
        .bytes()
        .as_chunks::<4>()
        .0
        .iter()
        .map(|p| p[0].max(p[1]).max(p[2]))
        .collect();
    let (mut left, mut top, mut right, mut bottom) = (width, height, 0, 0);
    for y in 0..height {
        for x in 0..width {
            if original[(y * width + x) as usize] != 0 {
                left = left.min(x);
                top = top.min(y);
                right = right.max(x + 1);
                bottom = bottom.max(y + 1);
            }
        }
    }
    if right <= left || bottom <= top {
        return None;
    }
    let px = (5.0 * scale).round() as i32;
    let py = (2.0 * scale).round() as i32;
    let old_width = width;
    let width = right - left + px * 2;
    let height = bottom - top + py * 2;
    let mut mask = vec![0; (width * height) as usize];
    for y in top..bottom {
        for x in left..right {
            mask[((y - top + py) * width + x - left + px) as usize] =
                original[(y * old_width + x) as usize];
        }
    }
    let sample = |x: i32, y: i32| {
        if x >= 0 && y >= 0 && x < width && y < height {
            mask[(y * width + x) as usize]
        } else {
            0
        }
    };
    let mut outline = vec![0; mask.len()];
    let mut shadow = vec![0; mask.len()];
    for y in 0..height {
        for x in 0..width {
            let index = (y * width + x) as usize;
            let mut maximum = 0;
            let mut sum = 0;
            for oy in -1..=1 {
                for ox in -1..=1 {
                    maximum = maximum.max(sample(x + ox, y + oy));
                    sum += sample(x + ox - 2, y + oy - 2) as u32;
                }
            }
            outline[index] = maximum;
            shadow[index] = (sum / 9) as u8;
        }
    }
    let at = placement.at(width, height);
    tint(
        pix,
        &shadow,
        width,
        height,
        at,
        style.shadow_color,
        style.shadow_opacity,
    );
    tint(
        pix,
        &outline,
        width,
        height,
        at,
        style.outline_color,
        style.outline_opacity,
    );
    tint(pix, &mask, width, height, at, style.color, 1.0);
    Rect::from_xywh(at.0 as f32, at.1 as f32, width as f32, height as f32)
}

/// Labels allow the bundled catalogue plus Tahoma; GDI handles glyph fallback.
fn resolve_family(requested: &str) -> String {
    aegis_fonts::catalog()
        .iter()
        .find(|font| font.family.eq_ignore_ascii_case(requested.trim()))
        .map(|font| font.family)
        .unwrap_or("Tahoma")
        .to_owned()
}

fn font_height(logical_pixels: f32, monitor_scale: f32) -> i32 {
    -(logical_pixels * monitor_scale).round() as i32
}

fn tint(
    pix: &mut Pixmap,
    mask: &[u8],
    width: i32,
    height: i32,
    at: (i32, i32),
    color: u32,
    opacity: f32,
) {
    let mut pixels = vec![0; mask.len() * 4];
    for (coverage, pixel) in mask.iter().zip(pixels.as_chunks_mut::<4>().0) {
        let alpha = ((*coverage as f32 * (color >> 24) as f32 / 255.0) * opacity.clamp(0.0, 1.0))
            .round() as u32;
        pixel.copy_from_slice(&[
            (((color >> 16) & 255) * alpha / 255) as u8,
            (((color >> 8) & 255) * alpha / 255) as u8,
            ((color & 255) * alpha / 255) as u8,
            alpha as u8,
        ]);
    }
    if let Some(layer) = Pixmap::from_vec(
        pixels,
        tiny_skia::IntSize::from_wh(width as u32, height as u32).unwrap(),
    ) {
        pix.draw_pixmap(
            at.0,
            at.1,
            layer.as_ref(),
            &PixmapPaint::default(),
            Transform::identity(),
            None,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn embedded_resources_register_and_gdi_selects_every_renamed_family() {
        let registration =
            aegis_fonts::register_from_current_module().expect("embedded font resources");
        assert!(registration.len() >= aegis_fonts::catalog().len());
        unsafe {
            let dc = CreateCompatibleDC(None);
            assert!(!dc.is_invalid());
            for info in aegis_fonts::catalog() {
                let family = resolve_family(info.family);
                assert_eq!(family, info.family);
                let face = crate::shell::wide(&family);
                let font = CreateFontW(
                    -22,
                    0,
                    0,
                    0,
                    FW_NORMAL.0 as i32,
                    0,
                    0,
                    0,
                    DEFAULT_CHARSET.0 as u32,
                    0,
                    0,
                    ANTIALIASED_QUALITY.0 as u32,
                    0,
                    PCWSTR(face.as_ptr()),
                );
                let old = SelectObject(dc, font);
                let mut actual = [0u16; 64];
                let count = GetTextFaceW(dc, Some(&mut actual));
                SelectObject(dc, old);
                let _ = DeleteObject(font);
                assert!(count > 0);
                let end = actual
                    .iter()
                    .position(|value| *value == 0)
                    .unwrap_or(actual.len());
                assert_eq!(String::from_utf16_lossy(&actual[..end]), info.family);
            }
            let _ = DeleteDC(dc);
        }
    }
    #[test]
    fn selection_is_limited_to_tahoma_and_the_embedded_catalogue() {
        for requested in [
            "Tahoma",
            " tahoma ",
            "Arial",
            "Segoe UI",
            "Malgun Gothic",
            "",
            "JHJ Missing Font 8AC450",
        ] {
            assert_eq!(resolve_family(requested), "Tahoma");
        }
        for font in aegis_fonts::catalog() {
            assert_eq!(resolve_family(font.family), font.family);
            assert_eq!(
                resolve_family(&format!(" {} ", font.family.to_ascii_lowercase())),
                font.family
            );
        }
    }
    #[test]
    fn canonical_logical_pixels_apply_monitor_scale_exactly_once() {
        let crystal_size = 52.0 / 3.0;
        for (scale, expected) in [(1.0, -17), (1.25, -22), (1.5, -26), (2.0, -35)] {
            assert_eq!(font_height(crystal_size, scale), expected);
        }
        assert_eq!(font_height(13.0, 1.0), -13);
    }
}
