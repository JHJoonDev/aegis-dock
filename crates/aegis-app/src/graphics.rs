use std::{
    collections::{HashMap, HashSet},
    ffi::c_void,
};
use tiny_skia::{
    Color, GradientStop, LinearGradient, Paint, PathBuilder, Pixmap, Point, Rect, SpreadMode,
    Stroke, Transform,
};
use windows::{
    core::*,
    Win32::{Foundation::*, Graphics::Gdi::*, UI::WindowsAndMessaging::*},
};

#[derive(Default)]
pub struct Surface {
    pub width: i32,
    pub height: i32,
    pub alpha: Vec<u8>,
}

impl Surface {
    pub fn hit(&self, x: i32, y: i32) -> bool {
        x >= 0
            && y >= 0
            && x < self.width
            && y < self.height
            && self
                .alpha
                .get((y * self.width + x) as usize)
                .copied()
                .unwrap_or(0)
                > 8
    }

    pub unsafe fn present(&mut self, hwnd: HWND, pix: &Pixmap, at: POINT) -> Result<()> {
        self.width = pix.width() as i32;
        self.height = pix.height() as i32;
        let mut dib = Dib::new(self.width, self.height)?;
        self.alpha.clear();
        self.alpha.reserve((self.width * self.height) as usize);
        for (src, dst) in pix
            .data()
            .as_chunks::<4>()
            .0
            .iter()
            .zip(dib.bytes().as_chunks_mut::<4>().0.iter_mut())
        {
            // Use genuine layered-window holes for hit-test-transparent pixels across processes.
            let bgra = layered_pixel(*src);
            dst.copy_from_slice(&bgra);
            self.alpha.push(bgra[3]);
        }
        UpdateLayeredWindow(
            hwnd,
            None,
            Some(&at),
            Some(&SIZE {
                cx: self.width,
                cy: self.height,
            }),
            dib.dc,
            Some(&POINT::default()),
            COLORREF(0),
            Some(&BLENDFUNCTION {
                BlendOp: AC_SRC_OVER as u8,
                SourceConstantAlpha: 255,
                AlphaFormat: AC_SRC_ALPHA as u8,
                BlendFlags: 0,
            }),
            ULW_ALPHA,
        )
    }
}

fn layered_pixel(rgba: [u8; 4]) -> [u8; 4] {
    if rgba[3] <= 8 {
        [0; 4]
    } else {
        [rgba[2], rgba[1], rgba[0], rgba[3]]
    }
}

pub struct Dib {
    pub dc: HDC,
    pub bitmap: HBITMAP,
    old: HGDIOBJ,
    bits: *mut c_void,
    width: i32,
    height: i32,
}
impl Dib {
    pub unsafe fn new(width: i32, height: i32) -> Result<Self> {
        let dc = CreateCompatibleDC(None);
        if dc.is_invalid() {
            return Err(Error::from_win32());
        }
        let mut bits = std::ptr::null_mut();
        let info = bitmap_info(width, height);
        let bitmap = match CreateDIBSection(dc, &info, DIB_RGB_COLORS, &mut bits, None, 0) {
            Ok(bitmap) => bitmap,
            Err(e) => {
                let _ = DeleteDC(dc);
                return Err(e);
            }
        };
        let old = SelectObject(dc, bitmap);
        Ok(Self {
            dc,
            bitmap,
            old,
            bits,
            width,
            height,
        })
    }
    // The DIB owns this buffer until Drop; all access is confined to the UI thread.
    pub unsafe fn bytes(&mut self) -> &mut [u8] {
        std::slice::from_raw_parts_mut(self.bits.cast(), (self.width * self.height * 4) as usize)
    }
}
impl Drop for Dib {
    fn drop(&mut self) {
        unsafe {
            SelectObject(self.dc, self.old);
            let _ = DeleteObject(self.bitmap);
            let _ = DeleteDC(self.dc);
        }
    }
}

pub fn bitmap_info(width: i32, height: i32) -> BITMAPINFO {
    BITMAPINFO {
        bmiHeader: BITMAPINFOHEADER {
            biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32,
            biWidth: width,
            biHeight: -height,
            biPlanes: 1,
            biBitCount: 32,
            biCompression: BI_RGB.0,
            ..Default::default()
        },
        ..Default::default()
    }
}

pub fn panel(pix: &mut Pixmap, rect: Rect, scale: f32) {
    // Keep the original skin in sync with the settings canvas preview.
    let stroke_width = scale.min(rect.width()).min(rect.height());
    let inset = stroke_width / 2.0;
    let (x, y, w, h) = (
        rect.x() + inset,
        rect.y() + inset,
        rect.width() - stroke_width,
        rect.height() - stroke_width,
    );
    if w <= 0.0 || h <= 0.0 {
        return;
    }
    let r = (9.0 * scale).min(w.min(h) / 2.0);
    let c = r * 0.552_284_8;
    let mut path = PathBuilder::new();
    path.move_to(x + r, y);
    path.line_to(x + w - r, y);
    path.cubic_to(x + w - r + c, y, x + w, y + r - c, x + w, y + r);
    path.line_to(x + w, y + h - r);
    path.cubic_to(x + w, y + h - r + c, x + w - r + c, y + h, x + w - r, y + h);
    path.line_to(x + r, y + h);
    path.cubic_to(x + r - c, y + h, x, y + h - r + c, x, y + h - r);
    path.line_to(x, y + r);
    path.cubic_to(x, y + r - c, x + r - c, y, x + r, y);
    path.close();
    let path = path.finish().unwrap();
    let mut paint = Paint {
        shader: LinearGradient::new(
            Point::from_xy(rect.x(), rect.y()),
            Point::from_xy(rect.x(), rect.bottom()),
            vec![
                GradientStop::new(0.0, Color::from_rgba8(255, 255, 255, 51)),
                GradientStop::new(1.0, Color::from_rgba8(255, 255, 255, 20)),
            ],
            SpreadMode::Pad,
            Transform::identity(),
        )
        .unwrap(),
        ..Default::default()
    };
    pix.fill_path(
        &path,
        &paint,
        tiny_skia::FillRule::Winding,
        Transform::identity(),
        None,
    );
    paint.set_color(Color::from_rgba8(255, 255, 255, 102));
    pix.stroke_path(
        &path,
        &paint,
        &Stroke {
            width: stroke_width,
            ..Default::default()
        },
        Transform::identity(),
        None,
    );
}

pub struct Icons {
    sources: HashMap<String, image::RgbaImage>,
    scaled: HashMap<(String, u32, u32), Pixmap>,
    missing: HashSet<String>,
}
impl Icons {
    pub fn new() -> Self {
        Self {
            sources: HashMap::new(),
            scaled: HashMap::new(),
            missing: HashSet::new(),
        }
    }
    pub fn clear(&mut self) {
        self.sources.clear();
        self.scaled.clear();
        self.missing.clear();
    }
    pub fn get(
        &mut self,
        key: &str,
        width: u32,
        height: u32,
        index: i32,
        explicit: bool,
    ) -> Option<&Pixmap> {
        let cache_key = format!("{key}|{index}|{explicit}");
        let entry = (cache_key.clone(), width, height);
        if self.missing.contains(&cache_key) {
            return None;
        }
        if !self.sources.contains_key(&cache_key) {
            let source = if explicit {
                image::ImageReader::open(key)
                    .ok()
                    .and_then(|reader| reader.with_guessed_format().ok())
                    .and_then(|reader| reader.decode().ok())
                    .map(|i| i.into_rgba8())
            } else {
                None
            }
            .or_else(|| unsafe { crate::shell::icon(key, index, explicit) });
            if let Some(source) = source {
                self.sources.insert(cache_key.clone(), source);
            } else {
                self.missing.insert(cache_key);
                return None;
            }
        }
        if !self.scaled.contains_key(&entry) {
            // Bound the cache during long fisheye sessions; sources remain available.
            if self.scaled.len() >= 128 {
                self.scaled.clear();
                self.scaled.shrink_to_fit();
            }
            let source = self.sources.get(&cache_key)?;
            let mut scaled = image::imageops::resize(
                source,
                width,
                height,
                image::imageops::FilterType::Lanczos3,
            )
            .into_raw();
            for p in scaled.as_chunks_mut::<4>().0 {
                for c in 0..3 {
                    p[c] = ((p[c] as u16 * p[3] as u16 + 127) / 255) as u8;
                }
            }
            self.scaled.insert(
                entry.clone(),
                Pixmap::from_vec(scaled, tiny_skia::IntSize::from_wh(width, height)?)?,
            );
        }
        self.scaled.get(&entry)
    }
}

pub fn nine_slice(
    pix: &mut Pixmap,
    source: &image::RgbaImage,
    dest: Rect,
    insets: &aegis_core::config::Insets,
) {
    nine_slice_alpha(pix, source, dest, insets, 1.0);
}

pub fn nine_slice_alpha(
    pix: &mut Pixmap,
    source: &image::RgbaImage,
    dest: Rect,
    insets: &aegis_core::config::Insets,
    opacity: f32,
) {
    let (sw, sh) = source.dimensions();
    let l = insets.left.max(0).min(sw as i32 / 2) as u32;
    let r = insets.right.max(0).min(sw as i32 / 2) as u32;
    let t = insets.top.max(0).min(sh as i32 / 2) as u32;
    let b = insets.bottom.max(0).min(sh as i32 / 2) as u32;
    let dw = dest.width().round() as u32;
    let dh = dest.height().round() as u32;
    let dx = [0, l.min(dw / 2), dw - r.min(dw / 2), dw];
    let dy = [0, t.min(dh / 2), dh - b.min(dh / 2), dh];
    let sx = [0, l, sw - r, sw];
    let sy = [0, t, sh - b, sh];
    for row in 0..3 {
        for col in 0..3 {
            let (w, h) = (dx[col + 1] - dx[col], dy[row + 1] - dy[row]);
            if w == 0 || h == 0 || sx[col + 1] == sx[col] || sy[row + 1] == sy[row] {
                continue;
            }
            let crop = image::imageops::crop_imm(
                source,
                sx[col],
                sy[row],
                sx[col + 1] - sx[col],
                sy[row + 1] - sy[row],
            )
            .to_image();
            let mut data =
                image::imageops::resize(&crop, w, h, image::imageops::FilterType::Lanczos3)
                    .into_raw();
            for p in data.as_chunks_mut::<4>().0 {
                for c in 0..3 {
                    p[c] = ((p[c] as u16 * p[3] as u16 + 127) / 255) as u8;
                }
            }
            if let Some(tile) = Pixmap::from_vec(data, tiny_skia::IntSize::from_wh(w, h).unwrap()) {
                pix.draw_pixmap(
                    dest.x().round() as i32 + dx[col] as i32,
                    dest.y().round() as i32 + dy[row] as i32,
                    tile.as_ref(),
                    &tiny_skia::PixmapPaint {
                        opacity,
                        ..Default::default()
                    },
                    Transform::identity(),
                    None,
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn procedural_panel_matches_light_translucent_preview() {
        let mut pix = Pixmap::new(120, 80).unwrap();
        panel(
            &mut pix,
            Rect::from_xywh(10.0, 10.0, 100.0, 60.0).unwrap(),
            1.0,
        );
        let top = pix.pixel(60, 15).unwrap().demultiply();
        let bottom = pix.pixel(60, 64).unwrap().demultiply();
        assert!(top.red() > 245 && top.green() > 245 && top.blue() > 245);
        assert!(bottom.red() > 245 && bottom.green() > 245 && bottom.blue() > 245);
        assert!((45..=51).contains(&top.alpha()));
        assert!((20..=25).contains(&bottom.alpha()));
        assert!(top.alpha() > bottom.alpha());
        assert_eq!(pix.pixel(0, 0).unwrap().alpha(), 0);
        assert_eq!(pix.pixel(10, 10).unwrap().alpha(), 0);
        assert!(pix.pixel(60, 10).unwrap().alpha() > top.alpha());
        let glass = crate::skin::Skin::load(
            Some("builtin:liquid-glass"),
            aegis_core::config::Edge::Bottom,
            1.0,
        )
        .unwrap();
        let mut glass_pix = Pixmap::new(120, 80).unwrap();
        nine_slice(
            &mut glass_pix,
            &glass.background,
            Rect::from_xywh(10.0, 10.0, 100.0, 60.0).unwrap(),
            &glass.spec.slice,
        );
        assert!(
            glass_pix.pixel(60, 40).unwrap().alpha() > pix.pixel(60, 40).unwrap().alpha() * 2,
            "JHJ original must be visibly clearer than Liquid Glass"
        );
    }

    #[test]
    fn low_alpha_hit_holes_are_zero_in_the_native_dib() {
        assert_eq!(layered_pixel([8, 4, 2, 8]), [0; 4]);
        assert_eq!(layered_pixel([100, 80, 40, 128]), [40, 80, 100, 128]);
    }

    #[test]
    fn alpha_hit_test_leaves_empty_pixels_and_bounds_transparent() {
        let surface = Surface {
            width: 2,
            height: 2,
            alpha: vec![0, 255, 8, 9],
        };
        assert!(!surface.hit(0, 0));
        assert!(surface.hit(1, 0));
        assert!(!surface.hit(0, 1));
        assert!(surface.hit(1, 1));
        assert!(!surface.hit(-1, 0));
        assert!(!surface.hit(2, 0));
        assert!(!surface.hit(0, 2));
    }

    #[test]
    fn nine_slice_keeps_corners_and_premultiplies_alpha() {
        let mut source = image::RgbaImage::from_pixel(3, 3, image::Rgba([0, 180, 0, 255]));
        source.put_pixel(0, 0, image::Rgba([200, 0, 0, 128]));
        source.put_pixel(2, 2, image::Rgba([0, 0, 240, 255]));
        let mut pix = Pixmap::new(11, 9).unwrap();
        let insets = aegis_core::config::Insets {
            left: 1,
            top: 1,
            right: 1,
            bottom: 1,
        };
        nine_slice(
            &mut pix,
            &source,
            Rect::from_xywh(1.0, 1.0, 9.0, 7.0).unwrap(),
            &insets,
        );
        let at = |x: usize, y: usize| &pix.data()[((y * 11 + x) * 4)..((y * 11 + x) * 4 + 4)];
        assert_eq!(at(1, 1), &[100, 0, 0, 128]);
        assert_eq!(at(9, 7), &[0, 0, 240, 255]);
        assert_eq!(at(5, 4), &[0, 180, 0, 255]);
        assert_eq!(at(0, 0), &[0, 0, 0, 0]);
    }

    #[test]
    fn dib_is_top_down_32bpp_and_writable() {
        unsafe {
            let mut dib = Dib::new(2, 3).unwrap();
            assert_eq!(dib.bytes().len(), 24);
            dib.bytes().copy_from_slice(&[17; 24]);
            assert_eq!(dib.bytes()[20], 17);
        }
        assert_eq!(bitmap_info(2, 3).bmiHeader.biHeight, -3);
        assert_eq!(bitmap_info(2, 3).bmiHeader.biBitCount, 32);
    }
}
