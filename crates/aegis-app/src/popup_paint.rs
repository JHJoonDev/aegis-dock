use crate::{
    graphics::Dib,
    menu::{row_top, Layout, Model, Row},
};
use tiny_skia::{Color, Paint, PathBuilder, Pixmap, PixmapPaint, Rect, Transform};
use windows::{
    core::*,
    Win32::{Foundation::*, Graphics::Gdi::*},
};

const SS: f32 = 3.0;

pub unsafe fn render(
    model: &Model,
    layout: &Layout,
    selected: Option<usize>,
    selected_edge: Option<usize>,
    open: bool,
) -> Result<Pixmap> {
    let mut image = Pixmap::new(
        (layout.width as f32 * SS) as u32,
        (layout.height as f32 * SS) as u32,
    )
    .ok_or_else(|| Error::new(E_OUTOFMEMORY, "popup bitmap"))?;
    let scale = layout.scale * SS;
    let root = scaled(layout.root);
    shadow(&mut image, root, scale, model.dark);
    if open {
        shadow(&mut image, scaled(layout.edges), scale, model.dark);
    }
    panel(&mut image, root, scale, model.dark);
    rows(
        &mut image,
        &model.root,
        root,
        scale,
        model,
        selected,
        layout.edges.left() < layout.root.left(),
    )?;
    if open {
        let rect = scaled(layout.edges);
        panel(&mut image, rect, scale, model.dark);
        rows(
            &mut image,
            &model.edges,
            rect,
            scale,
            model,
            selected_edge,
            false,
        )?;
    }
    // Supersample the actual popup, including typography, to avoid bitmap-looking GDI edges.
    let source = image::RgbaImage::from_raw(image.width(), image.height(), image.take()).unwrap();
    let mut data = image::imageops::resize(
        &source,
        layout.width as u32,
        layout.height as u32,
        image::imageops::FilterType::Lanczos3,
    )
    .into_raw();
    for pixel in data.as_chunks_mut::<4>().0 {
        for channel in 0..3 {
            pixel[channel] = pixel[channel].min(pixel[3]);
        }
    }
    Pixmap::from_vec(
        data,
        tiny_skia::IntSize::from_wh(layout.width as u32, layout.height as u32).unwrap(),
    )
    .ok_or_else(|| Error::new(E_FAIL, "popup pixels"))
}

fn scaled(r: Rect) -> Rect {
    Rect::from_xywh(r.x() * SS, r.y() * SS, r.width() * SS, r.height() * SS).unwrap()
}

fn rounded(pix: &mut Pixmap, rect: Rect, radius: f32, color: Color) {
    let (x, y, w, h, r) = (
        rect.x(),
        rect.y(),
        rect.width(),
        rect.height(),
        radius.min(rect.width() / 2.0).min(rect.height() / 2.0),
    );
    let mut path = PathBuilder::new();
    path.move_to(x + r, y);
    path.line_to(x + w - r, y);
    path.quad_to(x + w, y, x + w, y + r);
    path.line_to(x + w, y + h - r);
    path.quad_to(x + w, y + h, x + w - r, y + h);
    path.line_to(x + r, y + h);
    path.quad_to(x, y + h, x, y + h - r);
    path.line_to(x, y + r);
    path.quad_to(x, y, x + r, y);
    path.close();
    let mut paint = Paint::default();
    paint.set_color(color);
    pix.fill_path(
        &path.finish().unwrap(),
        &paint,
        tiny_skia::FillRule::Winding,
        Transform::identity(),
        None,
    );
}

fn panel(pix: &mut Pixmap, rect: Rect, scale: f32, dark: bool) {
    rounded(
        pix,
        rect,
        8.0 * scale,
        if dark {
            Color::from_rgba8(83, 85, 92, 248)
        } else {
            Color::from_rgba8(197, 201, 210, 248)
        },
    );
    let inner = Rect::from_xywh(
        rect.x() + scale / SS,
        rect.y() + scale / SS,
        rect.width() - 2.0 * scale / SS,
        rect.height() - 2.0 * scale / SS,
    )
    .unwrap();
    rounded(
        pix,
        inner,
        (8.0 * scale - scale / SS).max(0.0),
        if dark {
            Color::from_rgba8(31, 32, 36, 252)
        } else {
            Color::from_rgba8(252, 252, 254, 252)
        },
    );
}

fn shadow(pix: &mut Pixmap, rect: Rect, scale: f32, dark: bool) {
    let radius = 8.0 * scale;
    let blur = 7.0 * scale;
    let spread = 16.0 * scale;
    let cx = rect.x() + rect.width() / 2.0;
    let cy = rect.y() + rect.height() / 2.0 + 2.0 * scale;
    let left = (rect.left() - spread).max(0.0) as u32;
    let top = (rect.top() - spread).max(0.0) as u32;
    let right = (rect.right() + spread).min(pix.width() as f32) as u32;
    let bottom = (rect.bottom() + spread).min(pix.height() as f32) as u32;
    let width = pix.width();
    for y in top..bottom {
        for x in left..right {
            let qx = (x as f32 + 0.5 - cx).abs() - (rect.width() / 2.0 - radius);
            let qy = (y as f32 + 0.5 - cy).abs() - (rect.height() / 2.0 - radius);
            let distance =
                (qx.max(0.0).powi(2) + qy.max(0.0).powi(2)).sqrt() + qx.max(qy).min(0.0) - radius;
            let alpha = ((if dark { 100.0 } else { 56.0 })
                * (-distance.max(0.0).powi(2) / (2.0 * blur * blur)).exp())
            .round() as u8;
            let index = ((y * width + x) * 4) as usize;
            let old = pix.data()[index + 3] as u16;
            pix.data_mut()[index + 3] =
                (alpha as u16 + old * (255 - alpha as u16) / 255).min(255) as u8;
        }
    }
}

unsafe fn rows(
    pix: &mut Pixmap,
    rows: &[Row],
    panel: Rect,
    scale: f32,
    model: &Model,
    selected: Option<usize>,
    submenu_left: bool,
) -> Result<()> {
    for (index, row) in rows.iter().enumerate() {
        let y = panel.top() + row_top(rows, index, scale);
        if row.separator {
            let mut paint = Paint::default();
            paint.set_color(if model.dark {
                Color::from_rgba8(255, 255, 255, 22)
            } else {
                Color::from_rgba8(0, 0, 0, 24)
            });
            pix.fill_rect(
                Rect::from_xywh(
                    panel.left() + 12.0 * scale,
                    y + 4.0 * scale,
                    panel.width() - 24.0 * scale,
                    scale / SS,
                )
                .unwrap(),
                &paint,
                Transform::identity(),
                None,
            );
            continue;
        }
        let active = selected == Some(index) && row.enabled;
        let a = model.accent;
        if active {
            rounded(
                pix,
                Rect::from_xywh(
                    panel.left() + 5.0 * scale,
                    y + 2.0 * scale,
                    panel.width() - 10.0 * scale,
                    32.0 * scale,
                )
                .unwrap(),
                5.0 * scale,
                Color::from_rgba8(a[0], a[1], a[2], if model.dark { 51 } else { 25 }),
            );
            rounded(
                pix,
                Rect::from_xywh(
                    panel.left() + 5.0 * scale,
                    y + 10.0 * scale,
                    3.0 * scale,
                    16.0 * scale,
                )
                .unwrap(),
                1.5 * scale,
                Color::from_rgba8(a[0], a[1], a[2], 255),
            );
        }
        let color = if !row.enabled {
            if model.dark {
                [117, 120, 130]
            } else {
                [163, 167, 177]
            }
        } else if model.dark {
            [242, 244, 249]
        } else {
            [28, 33, 43]
        };
        let icon_color = if active {
            if model.dark {
                [a[0].max(115), a[1].max(160), a[2].max(205)]
            } else {
                a
            }
        } else {
            color
        };
        text(
            pix,
            row.glyph,
            17.0,
            Rect::from_xywh(panel.left() + 16.0 * scale, y, 20.0 * scale, 36.0 * scale).unwrap(),
            icon_color,
            scale,
            true,
        )?;
        text(
            pix,
            row.text,
            15.0,
            Rect::from_xywh(
                panel.left() + 47.0 * scale,
                y,
                panel.width() - 83.0 * scale,
                36.0 * scale,
            )
            .unwrap(),
            color,
            scale,
            false,
        )?;
        if row.checked || row.submenu {
            text(
                pix,
                if row.submenu {
                    if submenu_left {
                        "\u{e76b}"
                    } else {
                        "\u{e76c}"
                    }
                } else {
                    "\u{e73e}"
                },
                12.0,
                Rect::from_xywh(panel.right() - 29.0 * scale, y, 15.0 * scale, 36.0 * scale)
                    .unwrap(),
                if row.checked { icon_color } else { color },
                scale,
                true,
            )?;
        }
    }
    Ok(())
}

unsafe fn text(
    pix: &mut Pixmap,
    text: &str,
    size: f32,
    rect: Rect,
    color: [u8; 3],
    scale: f32,
    center: bool,
) -> Result<()> {
    let w = rect.width().ceil().max(1.0) as i32;
    let h = rect.height().ceil().max(1.0) as i32;
    let mut dib = Dib::new(w, h)?;
    dib.bytes().fill(0);
    let face = crate::shell::wide(if center {
        "Segoe Fluent Icons"
    } else {
        "Segoe UI Variable Text"
    });
    let font = CreateFontW(
        -(size * scale).round() as i32,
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
        ANTIALIASED_QUALITY.0 as u32,
        0,
        PCWSTR(face.as_ptr()),
    );
    if font.is_invalid() {
        return Err(Error::from_win32());
    }
    let old = SelectObject(dib.dc, font);
    SetBkMode(dib.dc, TRANSPARENT);
    SetTextColor(dib.dc, COLORREF(0xffffff));
    let mut text: Vec<u16> = text.encode_utf16().collect();
    let mut bounds = RECT {
        left: 0,
        top: 0,
        right: w,
        bottom: h,
    };
    DrawTextW(
        dib.dc,
        &mut text,
        &mut bounds,
        DT_VCENTER
            | DT_SINGLELINE
            | DT_NOPREFIX
            | DT_END_ELLIPSIS
            | if center { DT_CENTER } else { DT_LEFT },
    );
    SelectObject(dib.dc, old);
    let _ = DeleteObject(font);
    let mut data = dib.bytes().to_vec();
    for pixel in data.as_chunks_mut::<4>().0 {
        let alpha = pixel[0].max(pixel[1]).max(pixel[2]) as u16;
        pixel.copy_from_slice(&[
            (color[0] as u16 * alpha / 255) as u8,
            (color[1] as u16 * alpha / 255) as u8,
            (color[2] as u16 * alpha / 255) as u8,
            alpha as u8,
        ]);
    }
    let mask = Pixmap::from_vec(
        data,
        tiny_skia::IntSize::from_wh(w as u32, h as u32).unwrap(),
    )
    .unwrap();
    pix.draw_pixmap(
        rect.x().round() as i32,
        rect.y().round() as i32,
        mask.as_ref(),
        &PixmapPaint::default(),
        Transform::identity(),
        None,
    );
    Ok(())
}
