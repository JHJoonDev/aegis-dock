use crate::{
    ini::{number, Ini, Values},
    CompatError, ImportedSkin, SkinExtras,
};
use aegis_core::{config::Insets, skin::SkinSpec};
use std::{
    fs,
    path::{Component, Path, PathBuf},
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkinEntry {
    pub name: String,
    pub path: PathBuf,
}

/// List directories with a background INI, sorted deterministically by name.
/// Missing or unreadable roots yield an empty list; malformed skins fail at load_skin.
pub fn list_skins(root: impl AsRef<Path>) -> Vec<SkinEntry> {
    let Ok(entries) = fs::read_dir(root) else {
        return Vec::new();
    };
    let mut result: Vec<_> = entries
        .filter_map(Result::ok)
        .filter_map(|entry| {
            let path = entry.path();
            if !path.is_dir() || find_ini(&path, "background.ini").is_none() {
                return None;
            }
            Some(SkinEntry {
                name: entry.file_name().to_string_lossy().into_owned(),
                path,
            })
        })
        .collect();
    result.sort_by(|a, b| {
        a.name
            .to_lowercase()
            .cmp(&b.name.to_lowercase())
            .then(a.name.cmp(&b.name))
    });
    result
}

/// Picker view of installed skins. The supplied config list replaces the default list;
/// show_hidden bypasses filtering without deleting or modifying any installed files.
pub fn list_skins_filtered(
    root: impl AsRef<Path>,
    hidden: &[String],
    show_hidden: bool,
) -> Vec<SkinEntry> {
    list_skins(root)
        .into_iter()
        .filter(|entry| show_hidden || !is_skin_hidden(&entry.name, hidden))
        .collect()
}

pub fn is_skin_hidden(name: &str, hidden: &[String]) -> bool {
    hidden
        .iter()
        .any(|candidate| candidate.eq_ignore_ascii_case(name))
}

pub fn load_skin(dir: &Path) -> Result<SkinSpec, CompatError> {
    Ok(load_skin_with_extras(dir)?.spec)
}

pub fn load_skin_with_extras(dir: &Path) -> Result<ImportedSkin, CompatError> {
    let background_path = find_ini(dir, "background.ini").ok_or_else(|| {
        CompatError::Parse(format!("missing Background.ini in {}", dir.display()))
    })?;
    let background = Ini::read(&background_path)?;
    let bg = background.section("background");
    if bg.is_empty() {
        return Err(CompatError::Parse("missing [Background] section".into()));
    }
    let separator_ini = match find_ini(dir, "separator.ini") {
        Some(path) => Ini::read(&path)?,
        None => Ini::default(),
    };
    let separator = separator_ini.section("separator");
    let spec = SkinSpec {
        name: dir
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .into_owned(),
        background: image(dir, &bg)?,
        slice: insets(&bg, ""),
        outside: insets(&bg, "outside-"),
        separator: image(dir, &separator)?,
        separator_slice: insets(&separator, ""),
        // All 30 installed skins use one Background and one Separator image. No
        // per-edge variant format was observed, so do not claim support for it.
        per_edge: false,
        ..SkinSpec::default()
    };
    Ok(ImportedSkin {
        spec,
        extras: SkinExtras {
            background_sections: background.0,
            separator_sections: separator_ini.0,
        },
    })
}

/// Current registry-selected skin under the detected installation, if available.
/// Does not fall back to another skin or read/write any application config.
pub fn current_rocketdock_skin_dir() -> Option<PathBuf> {
    let config = crate::import_settings_from_registry().ok()?;
    skin_dir(
        &crate::locate_install()?,
        config.appearance.skin.as_deref()?,
    )
}

fn skin_dir(install: &Path, name: &str) -> Option<PathBuf> {
    // Theme is a single folder name; reject paths without interpreting them.
    if name.is_empty() || matches!(name, "." | "..") || name.contains(['/', '\\', ':']) {
        return None;
    }
    let dir = install.join("Skins").join(name);
    dir.is_dir().then_some(dir)
}

fn find_ini(dir: &Path, name: &str) -> Option<PathBuf> {
    fs::read_dir(dir)
        .ok()?
        .filter_map(Result::ok)
        .find(|e| e.file_name().to_string_lossy().eq_ignore_ascii_case(name) && e.path().is_file())
        .map(|e| e.path())
}

fn image(dir: &Path, values: &Values) -> Result<Option<PathBuf>, CompatError> {
    let Some(value) = values.get("image").filter(|v| !v.is_empty()) else {
        return Ok(None);
    };
    // Treat Windows separators consistently even when tests run on another OS.
    let value = value.replace('\\', "/");
    let path = Path::new(&value);
    if value.contains(':')
        || path
            .components()
            .any(|c| !matches!(c, Component::Normal(_) | Component::CurDir))
    {
        return Err(CompatError::Parse(
            "skin image must be a relative path without parent traversal".into(),
        ));
    }
    Ok(Some(dir.join(path)))
}

fn insets(values: &Values, prefix: &str) -> Insets {
    let get = |edge: &str| {
        number(values, &format!("{prefix}{edge}margin"))
            .unwrap_or(0.0)
            .clamp(0.0, 16384.0) as i32
    };
    Insets {
        left: get("left"),
        top: get("top"),
        right: get("right"),
        bottom: get("bottom"),
    }
}
