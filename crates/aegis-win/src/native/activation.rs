use windows::core::{Error, Result};
use windows::Win32::{
    Foundation::{E_ACCESSDENIED, HWND},
    System::Threading::{AttachThreadInput, GetCurrentThreadId},
    UI::WindowsAndMessaging::{
        AllowSetForegroundWindow, FlashWindowEx, GetForegroundWindow, GetWindowThreadProcessId,
        IsIconic, IsWindow, IsWindowVisible, SetForegroundWindow, ShowWindowAsync, FLASHWINFO,
        FLASHW_TRAY, SW_RESTORE,
    },
};

struct InputAttachment(Vec<(u32, u32)>);
impl InputAttachment {
    fn attach(&mut self, current: u32, other: u32) {
        if current != other
            && other != 0
            && !self.0.contains(&(current, other))
            && unsafe { AttachThreadInput(current, other, true).as_bool() }
        {
            self.0.push((current, other));
        }
    }
}
impl Drop for InputAttachment {
    fn drop(&mut self) {
        for &(current, other) in self.0.iter().rev() {
            unsafe {
                let _ = AttachThreadInput(current, other, false);
            }
        }
    }
}

fn next_index(windows: &[HWND], foreground: HWND) -> Option<usize> {
    if windows.is_empty() {
        None
    } else {
        Some(
            windows
                .iter()
                .position(|&hwnd| hwnd == foreground)
                .map(|index| (index + 1) % windows.len())
                .unwrap_or(0),
        )
    }
}

/// Restore and activate a matching window, cycling if a supplied window is already foreground.
///
/// Call from a real user input handler. Windows foreground restrictions may still
/// deny activation; then the taskbar is flashed and an error is returned. This
/// function does not synthesize input or change foreground-lock system settings.
/// An empty/stale list returns Ok(None), distinct from a denied foreground request.
pub fn activate_or_cycle(windows: &[HWND]) -> Result<Option<HWND>> {
    let mut live: Vec<_> = windows
        .iter()
        .copied()
        .filter(|&hwnd| unsafe { IsWindow(hwnd).as_bool() && IsWindowVisible(hwnd).as_bool() })
        .collect();
    live.dedup();
    let foreground = unsafe { GetForegroundWindow() };
    let Some(index) = next_index(&live, foreground) else {
        return Ok(None);
    };
    let target = live[index];
    unsafe {
        if IsIconic(target).as_bool() {
            let _ = ShowWindowAsync(target, SW_RESTORE);
        }
        if SetForegroundWindow(target).as_bool() || GetForegroundWindow() == target {
            return Ok(Some(target));
        }
        let mut pid = 0;
        let target_thread = GetWindowThreadProcessId(target, Some(&mut pid));
        let _ = AllowSetForegroundWindow(pid);
        let foreground_thread = GetWindowThreadProcessId(foreground, None);
        let current = GetCurrentThreadId();
        let mut attachment = InputAttachment(Vec::new());
        attachment.attach(current, foreground_thread);
        attachment.attach(current, target_thread);
        if SetForegroundWindow(target).as_bool() || GetForegroundWindow() == target {
            return Ok(Some(target));
        }
        drop(attachment);
        let flash = FLASHWINFO {
            cbSize: std::mem::size_of::<FLASHWINFO>() as u32,
            hwnd: target,
            dwFlags: FLASHW_TRAY,
            uCount: 3,
            dwTimeout: 0,
        };
        let _ = FlashWindowEx(&flash);
    }
    Err(Error::new(
        E_ACCESSDENIED,
        "Windows denied foreground activation",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn cycling_policy_is_stable_and_wraps() {
        let windows: Vec<_> = [1usize, 2, 3].map(|value| HWND(value as *mut _)).into();
        assert_eq!(next_index(&[], HWND::default()), None);
        assert_eq!(next_index(&windows, HWND::default()), Some(0));
        assert_eq!(next_index(&windows, windows[0]), Some(1));
        assert_eq!(next_index(&windows, windows[2]), Some(0));
    }
}
