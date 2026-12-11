use crate::{
    ini::{boolean, number, Ini, Values},
    CompatError, Extras, ImportedSettings,
};
use aegis_core::config::{DockConfig, DockItem, Edge, ItemKind, Layering};
use std::{
    collections::BTreeSet,
    path::{Path, PathBuf},
};

/// Import portable settings. This never writes to the source or launches items.
pub fn import_settings_from_ini(path: impl AsRef<Path>) -> Result<DockConfig, CompatError> {
    Ok(import_settings_from_ini_with_extras(path)?.config)
}

pub fn import_settings_from_ini_with_extras(
    path: impl AsRef<Path>,
) -> Result<ImportedSettings, CompatError> {
    let ini = Ini::read(path.as_ref())?;
    // Portable files use [RocketDock]; [Settings] and a sectionless file are tolerated.
    let mut general = ini.section("");
    general.extend(ini.section("settings"));
    general.extend(ini.section("rocketdock"));
    Ok(convert_with_extras(general, ini.section("icons")))
}

/// Read HKCU\Software\RocketDock with read-only access, including its Icons subkey.
pub fn import_settings_from_registry() -> Result<DockConfig, CompatError> {
    Ok(import_settings_from_registry_with_extras()?.config)
}

#[cfg(windows)]
pub fn import_settings_from_registry_with_extras() -> Result<ImportedSettings, CompatError> {
    use winreg::{
        enums::{HKEY_CURRENT_USER, KEY_READ, KEY_WOW64_32KEY},
        RegKey,
    };
    fn values(key: &RegKey) -> Result<Values, CompatError> {
        let mut result = Values::new();
        for entry in key.enum_values() {
            let (name, _) = entry?;
            if let Ok(value) = key.get_value::<String, _>(&name) {
                result.insert(name.to_ascii_lowercase(), value);
            } else if let Ok(value) = key.get_value::<u32, _>(&name) {
                result.insert(name.to_ascii_lowercase(), value.to_string());
            }
        }
        Ok(result)
    }
    let root = RegKey::predef(HKEY_CURRENT_USER)
        .open_subkey_with_flags("Software\\RocketDock", KEY_READ | KEY_WOW64_32KEY)?;
    let icons = match root.open_subkey_with_flags("Icons", KEY_READ | KEY_WOW64_32KEY) {
        Ok(key) => values(&key)?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Values::new(),
        Err(e) => return Err(e.into()),
    };
    Ok(convert_with_extras(values(&root)?, icons))
}

#[cfg(not(windows))]
pub fn import_settings_from_registry_with_extras() -> Result<ImportedSettings, CompatError> {
    Err(CompatError::UnsupportedPlatform)
}

fn convert_with_extras(settings: Values, icon_values: Values) -> ImportedSettings {
    ImportedSettings {
        config: convert(&settings, &icon_values),
        extras: Extras {
            settings,
            icon_values,
        },
    }
}

fn convert(g: &Values, icons: &Values) -> DockConfig {
    // Numeric branches confirmed by native setter/coordinate analysis (t174).
    let mut c = DockConfig {
        edge: match g.get("side").and_then(|v| v.parse::<i32>().ok()) {
            Some(0) => Edge::Top,
            Some(2) => Edge::Left,
            Some(3) => Edge::Right,
            _ => Edge::Bottom,
        },
        ..DockConfig::default()
    };
    if let Some(n) = number(g, "monitor") {
        c.monitor = (n as u32).saturating_sub(1);
    }
    let a = &mut c.appearance;
    // Observed resting icons advance exactly IconMin pixels. Source has no
    // spacing key; the core's procedural default of 6 would introduce gaps.
    a.spacing = 0;
    macro_rules! uint {
        ($key:literal, $field:ident) => {
            if let Some(n) = number(g, $key) {
                a.$field = n.clamp(0.0, u32::MAX as f64) as u32;
            }
        };
    }
    uint!("iconmin", icon_size);
    uint!("iconmax", zoom_size);
    uint!("zoomticks", zoom_duration_ms);
    uint!("zoomticks", zoom_steps);
    uint!("hoverfx", hover_effect);
    uint!("iconactivationfx", activation_effect);
    uint!("iconquality", icon_quality);
    if let Some(n) = number(g, "zoomwidth") {
        a.zoom_width = n.clamp(0.1, 100.0) as f32;
    }
    if let Some(n) = number(g, "voffset") {
        a.edge_offset = n.clamp(i32::MIN as f64, i32::MAX as f64) as i32;
    }
    if let Some(n) = number(g, "offset") {
        a.centre_offset_percent = n.clamp(-100.0, 100.0) as f32;
    }
    if let Some(n) = number(g, "iconopacity") {
        a.opacity = (n / 100.0).clamp(0.0, 1.0) as f32;
    }
    if let Some(n) = number(g, "themeopacity") {
        a.background_opacity = (n / 100.0).clamp(0.0, 1.0) as f32;
    }
    if let Some(v) = boolean(g, "zoomopaque") {
        a.zoom_opaque = v;
    }
    if let Some(size) = g
        .get("fontsize")
        .and_then(|v| v.parse::<i32>().ok())
        .and_then(crate::font::logical_font_size)
    {
        a.label.size = size;
    }
    if let Some(v) = g.get("fontname") {
        a.label.font = v.clone();
    }
    if let Some(n) = number(g, "fontflags") {
        a.label.bold = (n as u32) & 1 != 0;
        a.label.italic = (n as u32) & 2 != 0;
    }
    if let Some(n) = color(g, "fontcolor") {
        a.label.color = n;
    }
    if let Some(n) = color(g, "fontoutlinecolor") {
        a.label.outline_color = n;
    }
    if let Some(n) = color(g, "fontshadowcolor") {
        a.label.shadow_color = n;
    }
    if let Some(n) = number(g, "fontoutlineopacity") {
        a.label.outline_opacity = (n / 100.0).clamp(0.0, 1.0) as f32;
    }
    if let Some(n) = number(g, "fontshadowopacity") {
        a.label.shadow_opacity = (n / 100.0).clamp(0.0, 1.0) as f32;
    }
    if let Some(v) = boolean(g, "hidelabels") {
        a.show_labels = !v;
    }
    if let Some(v) = g.get("theme").filter(|v| !v.is_empty()) {
        a.skin = Some(v.clone());
    }
    let b = &mut c.behavior;
    if let Some(v) = boolean(g, "autohide") {
        b.autohide = v;
    }
    if let Some(n) = number(g, "autohidedelay") {
        b.autohide_delay_ms = n.clamp(0.0, u32::MAX as f64) as u32;
    }
    if let Some(n) = number(g, "autohideticks") {
        b.autohide_steps = n.clamp(0.0, u32::MAX as f64) as u32;
    }
    if let Some(n) = number(g, "popupdelay") {
        b.popup_delay_ms = n.clamp(0.0, u32::MAX as f64) as u32;
    }
    if let Some(v) = boolean(g, "mouseactivate") {
        b.activate_on_hover = v;
    }
    if let Some(v) = boolean(g, "managewindows") {
        b.manage_windows = v;
    }
    if let Some(v) = boolean(g, "openrunning") {
        b.open_running = v;
    }
    if let Some(v) = g.get("hotkey-toggle").filter(|v| !v.is_empty()) {
        b.hotkey_toggle = Some(v.clone());
    }
    if let Some(v) = boolean(g, "showrunning") {
        b.show_running_indicator = v;
    }
    if let Some(v) = boolean(g, "lockicons") {
        b.lock_items = v;
    }
    if let Some(n) = number(g, "iconactivationfx") {
        b.launch_animation = n != 0.0;
    }
    b.layering = match g.get("zordermode").and_then(|v| v.parse::<i32>().ok()) {
        Some(0) => Layering::AlwaysOnTop,
        Some(2) => Layering::Desktop,
        _ => Layering::Normal,
    };
    if !icons.is_empty() {
        c.items.clear();
        // Enumerate actual keys to avoid allocating from an untrusted count. When
        // present, count is the upper bound; trailing registry values may be stale.
        let count = icons.get("count").and_then(|v| v.parse::<u32>().ok());
        let indices: BTreeSet<u32> = icons
            .keys()
            .filter_map(|k| k.split_once('-')?.0.parse().ok())
            .collect();
        for index in indices {
            if count.is_some_and(|count| index >= count) {
                continue;
            }
            let value = |key: &str| {
                icons
                    .get(&format!("{index}-{key}"))
                    .cloned()
                    .unwrap_or_default()
            };
            let separator = boolean(icons, &format!("{index}-isseparator")).unwrap_or(false);
            let target = value("command");
            // DLL docklets cannot be represented or executed safely by this core model.
            if !separator && (target.is_empty() || !value("dockletfile").is_empty()) {
                continue;
            }
            let (icon, icon_index) = icon_reference(&value("filename"));
            let (icon_full, icon_full_index) = icon_reference(&value("filename2"));
            c.items.push(DockItem {
                id: index as u64 + 1,
                label: value("title"),
                icon,
                icon_index,
                icon_full,
                icon_full_index,
                open_running: None,
                kind: if separator {
                    ItemKind::Separator
                } else {
                    ItemKind::Shortcut {
                        target,
                        args: value("arguments"),
                        workdir: value("workingdirectory"),
                    }
                },
            });
        }
    }
    c.validate();
    c
}

fn color(values: &Values, key: &str) -> Option<u32> {
    let value = number(values, key)?;
    // Interpret nonnegative COLORREF 0x00BBGGRR; system-color sentinels remain default.
    if !(0.0..=0x00ff_ffff as f64).contains(&value) {
        return None;
    }
    let bgr = value as u32;
    Some(0xff00_0000 | ((bgr & 0xff) << 16) | (bgr & 0xff00) | ((bgr >> 16) & 0xff))
}

fn icon_reference(value: &str) -> (Option<PathBuf>, i32) {
    if value.is_empty() {
        return (None, 0);
    }
    // Observed executable references carry ?decimal metadata. Its meaning is unknown;
    // it is not an evidenced shell icon index. Remove it, use the default icon.
    let path = match value.rsplit_once('?') {
        Some((path, suffix))
            if !suffix.is_empty() && suffix.bytes().all(|b| b.is_ascii_digit()) =>
        {
            path
        }
        _ => value,
    };
    (Some(PathBuf::from(path)), 0)
}
