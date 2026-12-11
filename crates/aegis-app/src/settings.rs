/// Executable filename built by `crates/aegis-settings` (`[[bin]] name = "aegis-dock-settings"`).
pub const SETTINGS_EXECUTABLE_NAME: &str = "aegis-dock-settings.exe";

/// Open settings for the default profile.
pub fn open() {
    open_for_config(&aegis_core::config::DockConfig::default_path());
}

/// Resolve the settings executable located beside `aegis-dock.exe`.
pub fn resolve_settings_executable(current_exe: &std::path::Path) -> Option<std::path::PathBuf> {
    current_exe
        .parent()
        .map(|parent| parent.join(SETTINGS_EXECUTABLE_NAME))
}

/// Launch the settings executable beside aegis-dock.exe, preserving the selected configuration.
pub fn open_for_config(path: &std::path::Path) {
    let executable = std::env::current_exe()
        .ok()
        .and_then(|p| resolve_settings_executable(&p));
    if let Some(executable) = executable {
        let mut command = std::process::Command::new(executable);
        command.arg("--config").arg(path);
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            command.creation_flags(0x08000000);
        }
        if let Err(error) = command.spawn() {
            eprintln!("open settings: {error}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn settings_executable_resolves_beside_dock_binary() {
        let resolved = resolve_settings_executable(Path::new("bin/aegis-dock.exe")).unwrap();
        assert_eq!(resolved, Path::new("bin").join("aegis-dock-settings.exe"));
    }

    #[test]
    fn settings_executable_matches_settings_crate_bin_name() {
        let manifest = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../aegis-settings/Cargo.toml");
        let text = std::fs::read_to_string(&manifest).expect("read aegis-settings Cargo.toml");
        let expected_stem = SETTINGS_EXECUTABLE_NAME
            .strip_suffix(".exe")
            .expect(".exe suffix");
        assert!(
            text.contains(&format!("name = \"{expected_stem}\"")),
            "SETTINGS_EXECUTABLE_NAME must match [[bin]] name in crates/aegis-settings/Cargo.toml"
        );
    }
}
