//! Renderer-independent descriptions of optional skin images.

use crate::config::Insets;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// Defaults selected from alpha-weighted installed-skin saturation (mean>=.18, p95>=.35).
/// Names are format identifiers only; no third-party artwork is distributed.
pub const DEFAULT_HIDDEN_SKINS: &[&str] = &[
    "AstroLife",
    "AstroOrange",
    "Inspirat",
    "Minired",
    "Painting",
    "ProtoClay",
    "ProtoSea",
    "ProtoSky",
    "ProtoTree",
    "ToonBLue",
    "ZaKtoon",
];

/// `appearance.skin` value selecting AegisDock's own procedurally drawn background.
/// A missing value cannot be stored in TOML, so this explicit identifier is used instead.
pub const PROCEDURAL_SKIN: &str = "procedural";

/// A borrowed runtime source. File paths serialize through the legacy SkinSpec path fields;
/// embedded asset payloads are deliberately excluded from serialized skin descriptions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SkinImage<'a> {
    /// An image supplied by the user's installation or file picker.
    File(&'a Path),
    /// Original image bytes embedded in the executable.
    Embedded(&'a [u8]),
}

/// Optional nine-slice assets; absent images request procedural drawing.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct SkinSpec {
    /// User-visible name of the skin.
    pub name: String,
    /// Background image path, or procedural background when absent.
    pub background: Option<PathBuf>,
    /// Fixed nine-slice borders in source-image pixels.
    pub slice: Insets,
    /// Background extension beyond the icon area, in pixels.
    pub outside: Insets,
    /// Separator image path, or procedural separator when absent.
    pub separator: Option<PathBuf>,
    /// Fixed borders for the separator image.
    pub separator_slice: Insets,
    /// Whether skin image selection depends on the dock edge.
    pub per_edge: bool,
    /// Optional executable-owned PNG data; takes precedence over the file path.
    #[serde(skip)]
    pub background_bytes: Option<&'static [u8]>,
    /// Optional executable-owned separator PNG data; takes precedence over the file path.
    #[serde(skip)]
    pub separator_bytes: Option<&'static [u8]>,
    /// Source pixels per nominal logical pixel (1 for legacy skins, 2 for built-ins).
    pub asset_scale: f32,
    /// True when slice borders already include the outside geometry. Legacy INI import is false.
    pub slice_includes_outside: bool,
}

impl Default for SkinSpec {
    fn default() -> Self {
        Self {
            name: "AegisDock".into(),
            background: None,
            slice: Insets::default(),
            outside: Insets::default(),
            separator: None,
            separator_slice: Insets::default(),
            per_edge: false,
            background_bytes: None,
            separator_bytes: None,
            asset_scale: 1.0,
            slice_includes_outside: false,
        }
    }
}

impl SkinSpec {
    /// Resolve the background, preferring embedded bytes over the legacy file field.
    pub fn background_source(&self) -> Option<SkinImage<'_>> {
        self.background_bytes
            .map(SkinImage::Embedded)
            .or_else(|| self.background.as_deref().map(SkinImage::File))
    }
    /// Resolve the separator, preferring embedded bytes over the legacy file field.
    pub fn separator_source(&self) -> Option<SkinImage<'_>> {
        self.separator_bytes
            .map(SkinImage::Embedded)
            .or_else(|| self.separator.as_deref().map(SkinImage::File))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn legacy_file_specs_keep_default_scale_and_roundtrip() {
        let spec: SkinSpec = toml::from_str("name='Synthetic'\nbackground='own.png'\n").unwrap();
        assert_eq!(spec.asset_scale, 1.0);
        assert!(!spec.slice_includes_outside);
        assert!(matches!(spec.background_source(), Some(SkinImage::File(_))));
        assert_eq!(
            toml::from_str::<SkinSpec>(&toml::to_string(&spec).unwrap()).unwrap(),
            spec
        );
    }
    #[test]
    fn embedded_payload_wins_and_is_not_serialized() {
        let spec = SkinSpec {
            background: Some("fallback.png".into()),
            background_bytes: Some(b"synthetic"),
            ..SkinSpec::default()
        };
        assert_eq!(
            spec.background_source(),
            Some(SkinImage::Embedded(b"synthetic"))
        );
        let encoded = toml::to_string(&spec).unwrap();
        assert!(!encoded.contains("synthetic"));
        assert!(toml::from_str::<SkinSpec>(&encoded)
            .unwrap()
            .background_bytes
            .is_none());
    }
}
