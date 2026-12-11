use std::sync::OnceLock;
use windows::{
    core::*,
    Win32::{
        Foundation::*,
        System::{LibraryLoader::*, Registry::*},
        UI::{HiDpi::*, Shell::*, WindowsAndMessaging::*},
    },
};

pub const CALLBACK: u32 = WM_APP + 1;
#[derive(Default)]
pub struct Tray {
    window: HWND,
    visible: bool,
    dark: bool,
}
impl Tray {
    pub unsafe fn sync(&mut self, window: HWND, enabled: bool) {
        self.window = window;
        if !enabled {
            self.remove();
            return;
        }
        let dark = taskbar_dark();
        if self.visible && dark == self.dark {
            return;
        }
        let mut data = self.data();
        data.uFlags = NIF_ICON | NIF_TIP | NIF_MESSAGE;
        data.uCallbackMessage = CALLBACK;
        let id = if dark { 3 } else { 2 };
        if let Ok(instance) = GetModuleHandleW(None) {
            let size = (16 * GetDpiForWindow(window) / 96).max(16) as i32;
            if let Ok(icon) = LoadImageW(
                instance,
                PCWSTR(id as *const u16),
                IMAGE_ICON,
                size,
                size,
                LR_SHARED,
            ) {
                data.hIcon = HICON(icon.0);
            }
        }
        let tip: Vec<u16> = "AegisDock".encode_utf16().collect();
        data.szTip[..tip.len()].copy_from_slice(&tip);
        self.visible =
            Shell_NotifyIconW(if self.visible { NIM_MODIFY } else { NIM_ADD }, &data).as_bool();
        self.dark = dark;
    }
    pub unsafe fn remove(&mut self) {
        if self.visible {
            let _ = Shell_NotifyIconW(NIM_DELETE, &self.data());
            self.visible = false;
        }
    }
    pub fn invalidate(&mut self) {
        self.visible = false;
    }
    fn data(&self) -> NOTIFYICONDATAW {
        NOTIFYICONDATAW {
            cbSize: std::mem::size_of::<NOTIFYICONDATAW>() as u32,
            hWnd: self.window,
            uID: 1,
            ..Default::default()
        }
    }
}
impl Drop for Tray {
    fn drop(&mut self) {
        unsafe {
            self.remove();
        }
    }
}
pub unsafe fn restart_message() -> u32 {
    static MESSAGE: OnceLock<u32> = OnceLock::new();
    *MESSAGE.get_or_init(|| RegisterWindowMessageW(w!("TaskbarCreated")))
}
unsafe fn taskbar_dark() -> bool {
    let mut light = 1u32;
    let mut bytes = 4;
    let _ = RegGetValueW(
        HKEY_CURRENT_USER,
        w!("Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize"),
        w!("SystemUsesLightTheme"),
        RRF_RT_REG_DWORD,
        None,
        Some((&mut light as *mut u32).cast()),
        Some(&mut bytes),
    );
    light == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn embedded_brand_and_tray_icons_are_loadable() {
        unsafe {
            let instance = GetModuleHandleW(None).unwrap();
            for id in [1, 2, 3] {
                assert!(!LoadIconW(instance, crate::shell::resource_id(id))
                    .unwrap()
                    .is_invalid());
            }
        }
    }
}
