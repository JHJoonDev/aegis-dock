use std::path::PathBuf;

/// Locate an existing installation without starting RocketDock or changing its settings.
/// Checks Inno Setup uninstall metadata, then standard Program Files directories.
#[cfg(windows)]
pub fn locate_install() -> Option<PathBuf> {
    use winreg::{
        enums::{
            HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_32KEY, KEY_WOW64_64KEY,
        },
        RegKey,
    };
    let mut candidates = Vec::new();
    for hive in [HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE] {
        for view in [KEY_WOW64_32KEY, KEY_WOW64_64KEY] {
            if let Ok(key) = RegKey::predef(hive).open_subkey_with_flags(
                r"Software\Microsoft\Windows\CurrentVersion\Uninstall\RocketDock_is1",
                KEY_READ | view,
            ) {
                if let Ok(value) = key.get_value::<String, _>("InstallLocation") {
                    if !value.trim().is_empty() {
                        candidates.push(PathBuf::from(value));
                    }
                }
            }
        }
    }
    for variable in ["ProgramFiles(x86)", "ProgramW6432", "ProgramFiles"] {
        if let Some(path) = std::env::var_os(variable) {
            candidates.push(PathBuf::from(path).join("RocketDock"));
        }
    }
    first_install(candidates)
}

#[cfg(not(windows))]
pub fn locate_install() -> Option<PathBuf> {
    None
}

#[cfg(any(windows, test))]
fn first_install(candidates: impl IntoIterator<Item = PathBuf>) -> Option<PathBuf> {
    candidates
        .into_iter()
        .find(|path| path.join("RocketDock.exe").is_file() && path.join("Skins").is_dir())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ignores_missing_and_incomplete_installations() {
        let root =
            std::env::temp_dir().join(format!("aegis-compat-install-{}", std::process::id()));
        let incomplete = root.join("incomplete");
        let complete = root.join("complete");
        std::fs::create_dir_all(&incomplete).unwrap();
        std::fs::create_dir_all(complete.join("Skins")).unwrap();
        std::fs::write(
            complete.join("RocketDock.exe"),
            b"synthetic placeholder, never executed",
        )
        .unwrap();
        assert_eq!(
            first_install([root.join("missing"), incomplete, complete.clone()]),
            Some(complete)
        );
        std::fs::remove_dir_all(root).unwrap();
    }
}
