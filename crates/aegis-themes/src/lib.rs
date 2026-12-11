//! Original, offline, embedded dock themes. No installation or external image path is required.
use aegis_core::{config::Insets, skin::SkinSpec};
use serde::Deserialize;
use std::sync::OnceLock;

#[derive(Debug, Clone)]
pub struct ThemeInfo {
    pub id: &'static str,
    pub name_ko: String,
    pub name_en: String,
    pub background_png: &'static [u8],
    pub separator_png: &'static [u8],
    /// Recommended logical padding; users can still override Appearance geometry.
    pub padding: i32,
    pub separator_ratio: f32,
    pub spec: SkinSpec,
}

impl ThemeInfo {
    pub fn config_key(&self) -> String {
        format!("builtin:{}", self.id)
    }
}

#[derive(Deserialize)]
struct ThemeDoc {
    id: String,
    name_ko: String,
    name_en: String,
    asset_scale: f32,
    padding: i32,
    separator_ratio: f32,
    slice_includes_outside: bool,
    slice: Insets,
    outside: Insets,
    separator_slice: Insets,
    images: Images,
}
#[derive(Deserialize)]
struct Images {
    background: String,
    separator: String,
}

fn parse(
    id: &'static str,
    metadata: &str,
    background: &'static [u8],
    separator: &'static [u8],
) -> ThemeInfo {
    let doc: ThemeDoc =
        toml::from_str(metadata).expect("generated built-in theme metadata must be valid");
    assert_eq!(doc.id, id);
    assert_eq!(doc.images.background, "background.png");
    assert_eq!(doc.images.separator, "separator.png");
    let spec = SkinSpec {
        name: doc.name_en.clone(),
        slice: doc.slice,
        outside: doc.outside,
        separator_slice: doc.separator_slice,
        background_bytes: Some(background),
        separator_bytes: Some(separator),
        asset_scale: doc.asset_scale,
        slice_includes_outside: doc.slice_includes_outside,
        ..SkinSpec::default()
    };
    ThemeInfo {
        id,
        name_ko: doc.name_ko,
        name_en: doc.name_en,
        background_png: background,
        separator_png: separator,
        padding: doc.padding,
        separator_ratio: doc.separator_ratio,
        spec,
    }
}

macro_rules! theme {
    ($id:literal) => {
        parse(
            $id,
            include_str!(concat!("../../../assets/themes/", $id, "/theme.toml")),
            include_bytes!(concat!("../../../assets/themes/", $id, "/background.png")),
            include_bytes!(concat!("../../../assets/themes/", $id, "/separator.png")),
        )
    };
}

/// Built-ins in picker order. The first entry is the default for new configurations.
pub fn builtin_themes() -> &'static [ThemeInfo] {
    static THEMES: OnceLock<Vec<ThemeInfo>> = OnceLock::new();
    THEMES
        .get_or_init(|| {
            vec![
                theme!("obsidian"),
                theme!("graphite"),
                theme!("midnight"),
                theme!("frost"),
                theme!("mica"),
                theme!("liquid-glass"),
                theme!("slate"),
                theme!("shelf"),
                theme!("minimal"),
            ]
        })
        .as_slice()
}

pub fn find(id: &str) -> Option<&'static ThemeInfo> {
    let id = id.strip_prefix("builtin:").unwrap_or(id);
    builtin_themes().iter().find(|theme| theme.id == id)
}

/// Unknown IDs fall back to Obsidian Monochrome. Use find() when the caller needs strict validation.
pub fn load(id: &str) -> SkinSpec {
    find(id).unwrap_or(&builtin_themes()[0]).spec.clone()
}

#[cfg(test)]
mod tests {
    use super::*;
    fn png_size(data: &[u8]) -> (i32, i32) {
        assert!(data.starts_with(b"\x89PNG\r\n\x1a\n"));
        (
            u32::from_be_bytes(data[16..20].try_into().unwrap()) as i32,
            u32::from_be_bytes(data[20..24].try_into().unwrap()) as i32,
        )
    }
    #[test]
    fn every_original_theme_is_embedded_and_has_valid_nine_slice_geometry() {
        let themes = builtin_themes();
        assert_eq!(themes.len(), 9);
        for theme in themes {
            let s = &theme.spec;
            let (width, height) = png_size(theme.background_png);
            assert_eq!((width, height), (256, 128));
            assert!(s.background.is_none() && s.separator.is_none());
            assert_eq!(s.asset_scale, 2.0);
            assert!(s.slice_includes_outside);
            assert!(s.slice.left + s.slice.right < width && s.slice.top + s.slice.bottom < height);
            assert_eq!(png_size(theme.separator_png), (2, 128));
            assert!(!theme.name_ko.is_empty() && !theme.name_en.is_empty());
            assert_eq!(load(&theme.config_key()), *s);
        }
        assert!(
            themes
                .iter()
                .map(|t| t.background_png.len() + t.separator_png.len())
                .sum::<usize>()
                < 120_000
        );
    }
    #[test]
    fn unknown_theme_uses_obsidian_without_installation() {
        assert_eq!(load("not-present"), load("builtin:obsidian"));
        assert!(find("not-present").is_none());
    }
}
