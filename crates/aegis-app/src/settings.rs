/// Open settings for the default profile.
pub fn open() {
    open_for_config(&aegis_core::config::DockConfig::default_path());
}

/// Launch the settings executable beside aegis-dock.exe, preserving the selected configuration.
pub fn open_for_config(path: &std::path::Path) {
    let executable = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|p| p.join("aegis-settings.exe")));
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
