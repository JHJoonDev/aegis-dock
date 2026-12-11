//! Windows discovery and opt-in startup registration.
use base64::Engine;
use aegis_core::config::Insets;
use serde::Serialize;
use std::path::Path;
use windows::core::BOOL;
use windows::Win32::Foundation::{LPARAM, RECT};
use windows::Win32::Graphics::Gdi::{
    EnumDisplayMonitors, GetMonitorInfoW, HDC, HMONITOR, MONITORINFO, MONITORINFOEXW,
};
use winreg::{
    enums::{HKEY_CURRENT_USER, KEY_READ, KEY_WRITE},
    RegKey,
};

#[derive(Serialize)]
pub struct Monitor {
    index: usize,
    label: String,
    primary: bool,
}
#[derive(Serialize)]
pub struct Skin {
    name: String,
    path: String,
    thumbnail: Option<String>,
    slice: Insets,
    outside: Insets,
    name_ko: String,
    name_en: String,
    asset_scale: f32,
    slice_includes_outside: bool,
}
#[derive(Serialize)]
pub struct Catalog {
    pub monitors: Vec<Monitor>,
    pub skins: Vec<Skin>,
    pub accent: Option<String>,
    pub bundled_fonts: Vec<BundledFont>,
}
#[derive(Serialize)]
pub struct BundledFont {
    #[serde(flatten)]
    info: aegis_fonts::FontInfo,
    license_text: &'static str,
}
impl Catalog {
    pub fn discover(hidden_skins: &[String]) -> Self {
        let skins = skin_catalog(hidden_skins, false);
        Self {
            monitors: monitors(),
            skins,
            accent: accent(),
            bundled_fonts: aegis_fonts::catalog()
                .iter()
                .map(|info| BundledFont {
                    info: *info,
                    license_text: aegis_fonts::license_text(info.id).unwrap_or_default(),
                })
                .collect(),
        }
    }
}
fn image_data(path: &Path) -> Option<String> {
    if std::fs::metadata(path).ok()?.len() > 2 * 1024 * 1024 {
        return None;
    }
    let bytes = std::fs::read(path).ok()?;
    let mime = match path.extension()?.to_str()?.to_ascii_lowercase().as_str() {
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "bmp" => "image/bmp",
        "gif" => "image/gif",
        "ico" => "image/x-icon",
        _ => return None,
    };
    Some(format!(
        "data:{mime};base64,{}",
        base64::engine::general_purpose::STANDARD.encode(bytes)
    ))
}

pub fn skin_catalog(hidden_skins: &[String], show_hidden: bool) -> Vec<Skin> {
    let mut skins: Vec<_> = aegis_themes::builtin_themes()
        .iter()
        .map(|theme| Skin {
            name: theme.name_en.clone(),
            name_ko: theme.name_ko.clone(),
            name_en: theme.name_en.clone(),
            path: theme.config_key(),
            thumbnail: Some(format!(
                "data:image/png;base64,{}",
                base64::engine::general_purpose::STANDARD.encode(theme.background_png)
            )),
            slice: theme.spec.slice,
            outside: theme.spec.outside,
            asset_scale: theme.spec.asset_scale,
            slice_includes_outside: theme.spec.slice_includes_outside,
        })
        .collect();
    skins.extend(
        aegis_compat::locate_install()
            .map(|root| {
                aegis_compat::list_skins_filtered(root.join("Skins"), hidden_skins, show_hidden)
            })
            .unwrap_or_default()
            .into_iter()
            .map(|entry| {
                let spec = aegis_compat::load_skin(&entry.path).unwrap_or_default();
                Skin {
                    name_ko: entry.name.clone(),
                    name_en: entry.name.clone(),
                    name: entry.name,
                    path: entry.path.to_string_lossy().into_owned(),
                    thumbnail: spec.background.as_ref().and_then(|path| image_data(path)),
                    slice: spec.slice,
                    outside: spec.outside,
                    asset_scale: spec.asset_scale,
                    slice_includes_outside: spec.slice_includes_outside,
                }
            }),
    );
    skins
}
fn monitors() -> Vec<Monitor> {
    unsafe extern "system" fn collect(
        monitor: HMONITOR,
        _: HDC,
        _: *mut RECT,
        data: LPARAM,
    ) -> BOOL {
        let mut info = MONITORINFOEXW::default();
        info.monitorInfo.cbSize = std::mem::size_of::<MONITORINFOEXW>() as u32;
        if unsafe { GetMonitorInfoW(monitor, &mut info as *mut _ as *mut MONITORINFO) }.as_bool() {
            let rect = info.monitorInfo.rcMonitor;
            let primary = info.monitorInfo.dwFlags & 1 != 0;
            let end = info
                .szDevice
                .iter()
                .position(|&ch| ch == 0)
                .unwrap_or(info.szDevice.len());
            let device = String::from_utf16_lossy(&info.szDevice[..end]);
            unsafe { &mut *(data.0 as *mut Vec<Monitor>) }.push(Monitor {
                index: 0,
                label: format!(
                    "{} · {} × {}{}",
                    device.trim_start_matches("\\\\.\\"),
                    rect.right - rect.left,
                    rect.bottom - rect.top,
                    if primary {
                        " · 주 화면 / Primary"
                    } else {
                        ""
                    }
                ),
                primary,
            });
        }
        BOOL(1)
    }
    let mut monitors = Vec::<Monitor>::new();
    unsafe {
        let _ = EnumDisplayMonitors(
            None,
            None,
            Some(collect),
            LPARAM(&mut monitors as *mut _ as isize),
        );
    }
    monitors.sort_by_key(|monitor| !monitor.primary);
    if monitors.is_empty() {
        monitors.push(Monitor {
            index: 0,
            label: "주 화면 / Primary".into(),
            primary: true,
        });
    }
    for (index, monitor) in monitors.iter_mut().enumerate() {
        monitor.index = index;
    }
    monitors
}
fn accent() -> Option<String> {
    let key = RegKey::predef(HKEY_CURRENT_USER)
        .open_subkey(r"Software\Microsoft\Windows\DWM")
        .ok()?;
    let value: u32 = key.get_value("AccentColor").ok()?;
    Some(format!(
        "#{:02x}{:02x}{:02x}",
        value & 255,
        value >> 8 & 255,
        value >> 16 & 255
    ))
}
const RUN_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";

pub fn probe_hotkey(
    hwnd: windows::Win32::Foundation::HWND,
    key: aegis_core::hotkey::Hotkey,
) -> Result<(), String> {
    use windows::Win32::UI::Input::KeyboardAndMouse::{
        RegisterHotKey, UnregisterHotKey, HOT_KEY_MODIFIERS, MOD_NOREPEAT,
    };
    const PROBE_ID: i32 = 0x4A48;
    struct Registration(windows::Win32::Foundation::HWND);
    impl Drop for Registration {
        fn drop(&mut self) {
            unsafe {
                let _ = UnregisterHotKey(Some(self.0), PROBE_ID);
            }
        }
    }
    unsafe {
        RegisterHotKey(
            Some(hwnd),
            PROBE_ID,
            HOT_KEY_MODIFIERS(key.mods | MOD_NOREPEAT.0),
            key.vk,
        )
    }
    .map_err(|error| {
        format!("다른 앱에서 사용 중이거나 Windows에서 예약한 단축키입니다. ({error})")
    })?;
    let registration = Registration(hwnd);
    drop(registration);
    Ok(())
}

pub fn system_language() -> &'static str {
    if unsafe { windows::Win32::Globalization::GetUserDefaultUILanguage() } & 0x3ff == 0x12 {
        "ko"
    } else {
        "en"
    }
}
pub fn startup_enabled() -> bool {
    RegKey::predef(HKEY_CURRENT_USER)
        .open_subkey_with_flags(RUN_KEY, KEY_READ)
        .and_then(|key| key.get_value::<String, _>("AegisDock"))
        .is_ok()
}
pub fn set_startup(enabled: bool, config: &Path) -> Result<(), String> {
    let (key, _) = RegKey::predef(HKEY_CURRENT_USER)
        .create_subkey_with_flags(RUN_KEY, KEY_READ | KEY_WRITE)
        .map_err(|error| error.to_string())?;
    if enabled {
        let dock = std::env::current_exe()
            .map_err(|error| error.to_string())?
            .with_file_name("aegis-dock.exe");
        if !dock.is_file() {
            return Err("같은 폴더에서 aegis-dock.exe를 찾을 수 없습니다.".into());
        }
        let config = std::path::absolute(config).map_err(|error| error.to_string())?;
        let command = format!("\"{}\" --config \"{}\"", dock.display(), config.display());
        key.set_value("AegisDock", &command)
            .map_err(|error| error.to_string())
    } else {
        match key.delete_value("AegisDock") {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error.to_string()),
        }
    }
}
