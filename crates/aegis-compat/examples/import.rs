use aegis_compat::{
    current_rocketdock_skin_dir, import_settings_from_registry_with_extras, list_skins, load_skin,
    locate_install,
};
use std::path::PathBuf;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let root = std::env::args_os()
        .nth(1)
        .map(PathBuf::from)
        .or_else(locate_install)
        .unwrap_or_else(|| PathBuf::from(r"C:\Program Files (x86)\RocketDock"));
    let imported = import_settings_from_registry_with_extras()?;
    println!("{}", toml::to_string_pretty(&imported.config)?);
    println!(
        "# source values: general={}, icons={}",
        imported.extras.settings.len(),
        imported.extras.icon_values.len()
    );
    println!(
        "# current skin directory: {:?}",
        current_rocketdock_skin_dir()
    );
    // Skin metadata is emitted as TOML comments so stdout stays one parseable config.
    for entry in list_skins(root.join("Skins")) {
        match load_skin(&entry.path) {
            Ok(skin) => println!(
                "# skin: {:?}; background={:?}; slice={:?}; outside={:?}",
                skin.name, skin.background, skin.slice, skin.outside
            ),
            Err(e) => eprintln!("{}: {e}", entry.path.display()),
        }
    }
    Ok(())
}
