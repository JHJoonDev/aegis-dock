use aegis_core::hotkey::Hotkey;
use std::{marker::PhantomData, rc::Rc};
use windows::core::{w, Error, Result};
use windows::Win32::{
    Foundation::{E_INVALIDARG, HWND, LPARAM, WPARAM},
    UI::{
        Input::KeyboardAndMouse::{
            RegisterHotKey, UnregisterHotKey, HOT_KEY_MODIFIERS, MOD_NOREPEAT,
        },
        WindowsAndMessaging::{
            DeregisterShellHookWindow, GetWindowThreadProcessId, IsWindow, RegisterShellHookWindow,
            RegisterWindowMessageW,
        },
    },
};

/// A shell notification relevant to the running-window snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Change {
    /// A new top-level app window was created.
    Created(HWND),
    /// A window was destroyed and must be removed from the cache.
    Destroyed(HWND),
    /// A window was activated, including HSHELL_RUDEAPPACTIVATED.
    Activated(HWND),
    /// A window changed its displayed state, including a flash request.
    Redraw(HWND),
}

pub(super) fn decode_shell(wparam: WPARAM, lparam: LPARAM) -> Option<Change> {
    let window = HWND(lparam.0 as *mut _);
    if window.0.is_null() {
        return None;
    }
    match wparam.0 as u32 & !0x8000 {
        1 => Some(Change::Created(window)),
        2 => Some(Change::Destroyed(window)),
        4 => Some(Change::Activated(window)),
        6 => Some(Change::Redraw(window)),
        _ => None,
    }
}

/// Shell-hook registration; keep it alive while the owner window exists.
/// This guard belongs to the owner UI thread and is intentionally not Send/Sync.
#[derive(Debug)]
pub struct ShellHookRegistration {
    /// Registered `SHELLHOOK` message ID to compare in the window procedure.
    pub message_id: u32,
    hwnd: HWND,
    _thread: PhantomData<Rc<()>>,
}

/// Register shell notifications for a live window owned by the calling UI thread.
pub fn register_shell_hook(hwnd: HWND) -> Result<ShellHookRegistration> {
    if !owner_is_current_thread(hwnd) {
        return Err(Error::new(
            E_INVALIDARG,
            "a shell hook needs an owner window",
        ));
    }
    let message_id = unsafe { RegisterWindowMessageW(w!("SHELLHOOK")) };
    if message_id == 0 {
        return Err(Error::from_win32());
    }
    unsafe {
        RegisterShellHookWindow(hwnd).ok()?;
    }
    Ok(ShellHookRegistration {
        message_id,
        hwnd,
        _thread: PhantomData,
    })
}
impl Drop for ShellHookRegistration {
    fn drop(&mut self) {
        unsafe {
            let _ = DeregisterShellHookWindow(self.hwnd);
        }
    }
}

/// Own a nonrepeating global hotkey until dropped on the registering UI thread.
#[derive(Debug)]
pub struct HotkeyRegistration {
    hwnd: HWND,
    id: i32,
    hotkey: Hotkey,
    _thread: PhantomData<Rc<()>>,
}
impl HotkeyRegistration {
    /// Register an application-owned ID (0..=0xBFFF); conflicts return the Windows error.
    /// The owner HWND must belong to this thread and outlive this guard.
    pub fn new(hwnd: HWND, id: i32, hotkey: Hotkey) -> Result<Self> {
        if !owner_is_current_thread(hwnd) || !(0..=0xBFFF).contains(&id) || !hotkey.is_valid() {
            return Err(Error::new(E_INVALIDARG, "invalid global hotkey or owner"));
        }
        unsafe {
            RegisterHotKey(
                hwnd,
                id,
                HOT_KEY_MODIFIERS(hotkey.mods | MOD_NOREPEAT.0),
                hotkey.vk,
            )?;
        }
        Ok(Self {
            hwnd,
            id,
            hotkey,
            _thread: PhantomData,
        })
    }
    /// The WM_HOTKEY identifier belonging to this registration.
    pub fn id(&self) -> i32 {
        self.id
    }
    /// Parsed shortcut currently registered with Windows.
    pub fn hotkey(&self) -> Hotkey {
        self.hotkey
    }
}

fn owner_is_current_thread(hwnd: HWND) -> bool {
    !hwnd.0.is_null()
        && unsafe {
            IsWindow(hwnd).as_bool()
                && GetWindowThreadProcessId(hwnd, None)
                    == windows::Win32::System::Threading::GetCurrentThreadId()
        }
}
impl Drop for HotkeyRegistration {
    fn drop(&mut self) {
        unsafe {
            let _ = UnregisterHotKey(self.hwnd, self.id);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn decodes_shell_variants_without_touching_windows() {
        let hwnd = HWND(42usize as *mut _);
        assert_eq!(
            decode_shell(WPARAM(0x8004), LPARAM(42)),
            Some(Change::Activated(hwnd))
        );
        assert_eq!(
            decode_shell(WPARAM(0x8006), LPARAM(42)),
            Some(Change::Redraw(hwnd))
        );
        assert_eq!(
            decode_shell(WPARAM(2), LPARAM(42)),
            Some(Change::Destroyed(hwnd))
        );
        assert_eq!(decode_shell(WPARAM(99), LPARAM(42)), None);
        assert_eq!(decode_shell(WPARAM(1), LPARAM(0)), None);
    }

    #[test]
    fn rejects_missing_owner_without_registering_global_state() {
        assert!(register_shell_hook(HWND::default()).is_err());
        assert!(HotkeyRegistration::new(
            HWND::default(),
            1,
            Hotkey::parse("Ctrl+Alt+F23").unwrap()
        )
        .is_err());
    }
}
