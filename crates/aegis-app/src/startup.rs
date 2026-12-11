use aegis_core::config::{ConfigError, DockConfig};
use std::path::Path;

/// Import only when this dock has no configuration. Never write to the source installation.
pub fn load(path: &Path) -> Result<DockConfig, ConfigError> {
    if let Err(error) = DockConfig::migrate_default_if_needed(path) {
        eprintln!("legacy config migration: {error}");
    }
    if path.exists() {
        return DockConfig::load(path);
    }
    if let Some(install) = aegis_compat::locate_install() {
        match aegis_compat::import_settings_from_registry() {
            Ok(mut config) => {
                if let Some(skin) = &config.appearance.skin {
                    if !Path::new(skin).is_absolute() {
                        config.appearance.skin = Some(
                            install
                                .join("Skins")
                                .join(skin)
                                .to_string_lossy()
                                .into_owned(),
                        );
                    }
                }
                config.validate();
                return DockConfig::update(path, |latest| {
                    // Another writer may have created the file while import was being read.
                    if !path.exists() {
                        *latest = config;
                    }
                });
            }
            Err(error) => eprintln!("RocketDock import: {error}"),
        }
    }
    DockConfig::load(path)
}
