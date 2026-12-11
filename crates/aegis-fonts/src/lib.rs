//! Offline font catalog and Windows resource loading. TTF bytes belong only to aegis-dock.exe.
#![warn(missing_docs)]
pub mod build;
mod catalog;
#[cfg(windows)]
mod native;
#[cfg(windows)]
pub use native::*;

/// A bundled, renamed font family derived from a pinned free upstream source.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
pub struct FontInfo {
    /// Stable resource/family identifier; append _bold for the bold face resource.
    pub id: &'static str,
    /// Actual renamed family inside the subset TTF and stored in label.font.
    pub family: &'static str,
    /// Korean display name crediting the original family.
    pub display_ko: &'static str,
    /// English display name crediting the original family.
    pub display_en: &'static str,
    /// Whether a real bold face is supplied.
    pub has_bold: bool,
    /// SPDX license identifier.
    pub license: &'static str,
    /// Whether the upstream family provides Korean glyph coverage.
    pub korean: bool,
}
/// Return all bundled font families in stable UI order.
pub fn catalog() -> &'static [FontInfo] {
    catalog::FONTS
}
/// Return the original license and copyright text for a bundled family.
pub fn license_text(id: &str) -> Option<&'static str> {
    catalog::license_text(id)
}
