use aegis_core::{
    config::{Edge, Insets},
    skin::{SkinImage, SkinSpec},
};
use std::path::Path;

pub struct Skin {
    pub spec: SkinSpec,
    pub background: image::RgbaImage,
    pub separator: Option<image::RgbaImage>,
    pub indicator: Option<image::RgbaImage>,
    pub logical_outside: Insets,
    pub separator_native: Option<(u32, u32)>,
}
impl Skin {
    pub fn load(name: Option<&str>, edge: Edge, scale: f32) -> Option<Self> {
        if name == Some(aegis_core::skin::PROCEDURAL_SKIN) {
            return None;
        }
        let builtin = name.is_some_and(|name| name.starts_with("builtin:"));
        let mut spec = if builtin {
            aegis_themes::load(name.unwrap())
        } else {
            let path = match name {
                Some(input) if Path::new(input).is_absolute() || Path::new(input).is_dir() => {
                    input.into()
                }
                Some(input) => aegis_compat::locate_install()?.join("Skins").join(input),
                None => aegis_compat::current_rocketdock_skin_dir().or_else(|| {
                    aegis_compat::locate_install().map(|p| p.join("Defaults/DefaultSkin"))
                })?,
            };
            aegis_compat::load_skin(&path).ok()?
        };
        let asset_scale = spec.asset_scale.max(0.01);
        if !spec.slice_includes_outside {
            spec.slice = Insets {
                left: spec.slice.left + spec.outside.left,
                top: spec.slice.top + spec.outside.top,
                right: spec.slice.right + spec.outside.right,
                bottom: spec.slice.bottom + spec.outside.bottom,
            };
        }
        let source_scale = scale / asset_scale;
        let background = prepare_image(decode(spec.background_source()?)?, edge, source_scale);
        let separator_image = spec.separator_source().and_then(decode);
        let separator_native = separator_image.as_ref().map(|image| {
            let (w, h) = (
                image.width() as f32 / asset_scale,
                image.height() as f32 / asset_scale,
            );
            if matches!(edge, Edge::Left | Edge::Right) {
                (h.round() as u32, w.round() as u32)
            } else {
                (w.round() as u32, h.round() as u32)
            }
        });
        let separator = separator_image.map(|image| prepare_image(image, edge, source_scale));
        let indicator = if builtin {
            None
        } else {
            aegis_compat::locate_install().and_then(|root| {
                load_image(
                    &root.join("Defaults/DefaultIndicator/Indicator.png"),
                    edge,
                    scale,
                )
            })
        };
        let logical_outside = orient(spec.outside, edge, 1.0);
        spec.slice = orient(spec.slice, edge, source_scale);
        spec.separator_slice = orient(spec.separator_slice, edge, source_scale);
        spec.outside = orient(spec.outside, edge, scale);
        Some(Self {
            spec,
            background,
            separator,
            indicator,
            logical_outside,
            separator_native,
        })
    }
}

fn decode(source: SkinImage<'_>) -> Option<image::RgbaImage> {
    match source {
        SkinImage::Embedded(bytes) => image::load_from_memory(bytes)
            .ok()
            .map(|image| image.into_rgba8()),
        SkinImage::File(path) => image::ImageReader::open(path)
            .ok()?
            .with_guessed_format()
            .ok()?
            .decode()
            .ok()
            .map(|image| image.into_rgba8()),
    }
}
fn load_image(path: &Path, edge: Edge, scale: f32) -> Option<image::RgbaImage> {
    Some(prepare_image(decode(SkinImage::File(path))?, edge, scale))
}

fn prepare_image(image: image::RgbaImage, edge: Edge, scale: f32) -> image::RgbaImage {
    let image = match edge {
        Edge::Bottom => image,
        Edge::Top => image::imageops::rotate180(&image),
        Edge::Left => image::imageops::rotate90(&image),
        Edge::Right => image::imageops::rotate270(&image),
    };
    image::imageops::resize(
        &image,
        (image.width() as f32 * scale).round().max(1.0) as u32,
        (image.height() as f32 * scale).round().max(1.0) as u32,
        image::imageops::FilterType::Lanczos3,
    )
}

fn orient(i: Insets, edge: Edge, scale: f32) -> Insets {
    let (l, t, r, b) = match edge {
        Edge::Bottom => (i.left, i.top, i.right, i.bottom),
        Edge::Top => (i.right, i.bottom, i.left, i.top),
        Edge::Left => (i.bottom, i.left, i.top, i.right),
        Edge::Right => (i.top, i.right, i.bottom, i.left),
    };
    let pixel = |value| (value as f32 * scale).round() as i32;
    Insets {
        left: pixel(l),
        top: pixel(t),
        right: pixel(r),
        bottom: pixel(b),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn procedural_skin_value_selects_built_in_drawing() {
        assert!(Skin::load(Some(aegis_core::skin::PROCEDURAL_SKIN), Edge::Bottom, 1.0).is_none());
        let mut config = aegis_core::config::DockConfig::default();
        config.appearance.skin = Some(aegis_core::skin::PROCEDURAL_SKIN.into());
        let text = toml::to_string(&config).unwrap();
        let back: aegis_core::config::DockConfig = toml::from_str(&text).unwrap();
        assert_eq!(back.appearance.skin.as_deref(), Some("procedural"));
    }

    #[test]
    fn embedded_themes_load_without_files_and_scale_source_borders_once() {
        for theme in aegis_themes::builtin_themes() {
            let loaded = Skin::load(Some(&theme.config_key()), Edge::Bottom, 1.25).unwrap();
            assert_eq!(loaded.background.dimensions(), (160, 80));
            assert_eq!(loaded.separator_native, Some((1, 64)));
            assert_eq!(
                loaded.spec.slice,
                orient(theme.spec.slice, Edge::Bottom, 0.625)
            );
            assert_eq!(loaded.logical_outside, theme.spec.outside);
            assert!(loaded.indicator.is_none());
        }
        for edge in [Edge::Top, Edge::Left, Edge::Right] {
            let loaded = Skin::load(Some("builtin:graphite"), edge, 2.0).unwrap();
            assert_eq!(
                loaded.spec.slice,
                orient(aegis_themes::load("graphite").slice, edge, 1.0)
            );
        }
    }
    #[test]
    fn edge_rotation_maps_all_borders_and_scales_them() {
        let source = Insets {
            left: 1,
            top: 2,
            right: 3,
            bottom: 4,
        };
        assert_eq!(
            orient(source, Edge::Left, 2.0),
            Insets {
                left: 8,
                top: 2,
                right: 4,
                bottom: 6
            }
        );
        assert_eq!(
            orient(source, Edge::Right, 1.0),
            Insets {
                left: 2,
                top: 3,
                right: 4,
                bottom: 1
            }
        );
        assert_eq!(
            orient(source, Edge::Top, 1.0),
            Insets {
                left: 3,
                top: 4,
                right: 1,
                bottom: 2
            }
        );
    }
}
