//! Read-only import of user-owned RocketDock settings and skin descriptions.
mod extras;
mod font;
mod ini;
mod install;
mod settings;
mod skin;

pub use extras::{Extras, ImportedSettings, ImportedSkin, SkinExtras};
pub use font::rocketdock_font_height;
pub use install::locate_install;
pub use settings::{
    import_settings_from_ini, import_settings_from_ini_with_extras, import_settings_from_registry,
    import_settings_from_registry_with_extras,
};
pub use skin::{
    current_rocketdock_skin_dir, is_skin_hidden, list_skins, list_skins_filtered, load_skin,
    load_skin_with_extras, SkinEntry,
};

use std::{fmt, io};

#[derive(Debug)]
pub enum CompatError {
    Io(io::Error),
    Parse(String),
    UnsupportedPlatform,
}

impl fmt::Display for CompatError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "{e}"),
            Self::Parse(e) => write!(f, "invalid RocketDock data: {e}"),
            Self::UnsupportedPlatform => write!(f, "registry import requires Windows"),
        }
    }
}
impl std::error::Error for CompatError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(e) => Some(e),
            _ => None,
        }
    }
}
impl From<io::Error> for CompatError {
    fn from(value: io::Error) -> Self {
        Self::Io(value)
    }
}
