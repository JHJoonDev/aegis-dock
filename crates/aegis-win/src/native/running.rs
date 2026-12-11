use super::{
    hooks::{decode_shell, Change},
    resolve_target,
    target::{property_aumid, AppIdentity, ComApartment},
};
use crate::normalize_path;
use std::{
    cell::RefCell,
    collections::{BTreeMap, HashMap},
    path::{Path, PathBuf},
    time::SystemTime,
};
use windows::core::PWSTR;
use windows::Win32::{
    Foundation::{CloseHandle, BOOL, HANDLE, HWND, LPARAM, WPARAM},
    Graphics::Dwm::{DwmGetWindowAttribute, DWMWA_CLOAKED},
    Storage::Packaging::Appx::GetApplicationUserModelId,
    System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32,
        PROCESS_QUERY_LIMITED_INFORMATION,
    },
    UI::{
        Shell::PropertiesSystem::{IPropertyStore, SHGetPropertyStoreForWindow},
        WindowsAndMessaging::{
            EnumWindows, GetDesktopWindow, GetShellWindow, GetWindow, GetWindowLongPtrW,
            GetWindowTextLengthW, GetWindowTextW, GetWindowThreadProcessId, IsWindow,
            IsWindowVisible, GWL_EXSTYLE, GW_OWNER, WS_EX_NOACTIVATE, WS_EX_TOOLWINDOW,
        },
    },
};

/// One taskbar-like application window, including process and optional package identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunningWindow {
    /// Live top-level window handle; callers must revalidate it before use.
    pub hwnd: HWND,
    /// Process owning the top-level window.
    pub process_id: u32,
    /// Full process image path, or None when Windows denies process inspection.
    pub image_path: Option<PathBuf>,
    /// Explicit window AUMID, falling back to a packaged process AUMID.
    pub aumid: Option<String>,
    /// Current window caption, which can change independently of process identity.
    pub title: String,
    normalized_image: Option<String>,
}

#[derive(Debug, Clone)]
struct CachedTarget {
    modified: Option<SystemTime>,
    identity: AppIdentity,
    normalized_image: Option<String>,
}
type TargetCache = HashMap<PathBuf, CachedTarget>;

/// UI-thread snapshot of visible, unowned, non-tool, non-cloaked app windows.
/// Shell events update individual records; call `refresh` periodically as a fallback
/// because visibility and package-host transitions need not emit every shell event.
#[derive(Debug, Default)]
pub struct RunningTracker {
    windows: BTreeMap<usize, RunningWindow>,
    targets: RefCell<TargetCache>,
}
impl RunningTracker {
    /// Build a tracker and enumerate the current desktop immediately.
    pub fn new() -> windows::core::Result<Self> {
        let mut tracker = Self::default();
        tracker.refresh()?;
        Ok(tracker)
    }
    /// Replace the snapshot with current eligible windows in stable handle order.
    pub fn refresh(&mut self) -> windows::core::Result<()> {
        unsafe extern "system" fn collect(hwnd: HWND, data: LPARAM) -> BOOL {
            if let Some(window) = inspect_window(hwnd) {
                unsafe { &mut *(data.0 as *mut Vec<RunningWindow>) }.push(window);
            }
            BOOL(1)
        }
        let _com = ComApartment::enter().ok();
        let mut records = Vec::<RunningWindow>::new();
        unsafe {
            EnumWindows(Some(collect), LPARAM(&mut records as *mut _ as isize))?;
        }
        self.windows = records
            .into_iter()
            .map(|record| (record.hwnd.0 as usize, record))
            .collect();
        // Keep `self.targets` cached across refreshes; `identity()` invalidates `.lnk` entries via mtime.
        Ok(())
    }
    /// Clone the current records in deterministic handle order.
    pub fn snapshot(&self) -> Vec<RunningWindow> {
        self.windows.values().cloned().collect()
    }

    fn identity(&self, target: &Path) -> CachedTarget {
        let modified = if target
            .extension()
            .is_some_and(|extension| extension.eq_ignore_ascii_case("lnk"))
        {
            std::fs::metadata(target)
                .ok()
                .and_then(|metadata| metadata.modified().ok())
        } else {
            None
        };
        if let Some(cached) = self.targets.borrow().get(target) {
            if cached.modified == modified {
                return cached.clone();
            }
        }
        let identity = resolve_target(target).unwrap_or_else(|_| AppIdentity {
            image_path: Some(target.to_path_buf()),
            aumid: None,
        });
        let cached = CachedTarget {
            modified,
            normalized_image: identity.image_path.as_deref().map(normalize_path),
            identity,
        };
        self.targets
            .borrow_mut()
            .insert(target.to_path_buf(), cached.clone());
        cached
    }
    /// Whether an executable, .lnk or AppsFolder/AUMID target has an eligible live window.
    pub fn is_running(&self, target: &Path) -> bool {
        !self.windows_for(target).is_empty()
    }
    /// Return matching live HWNDs in stable order for predictable repeated-click cycling.
    /// AUMIDs are compared exactly; executable paths are normalized case-insensitively.
    pub fn windows_for(&self, target: &Path) -> Vec<HWND> {
        let cached = self.identity(target);
        self.windows
            .values()
            .filter(|window| {
                identity_matches(window, &cached.identity, cached.normalized_image.as_deref())
            })
            .filter(|window| live_record(window))
            .map(|window| window.hwnd)
            .collect()
    }
    /// Match a known AppUserModelID directly; a missing window AUMID is never guessed from a host exe.
    pub fn windows_for_aumid(&self, aumid: &str) -> Vec<HWND> {
        self.windows
            .values()
            .filter(|window| window.aumid.as_deref() == Some(aumid))
            .filter(|window| live_record(window))
            .map(|window| window.hwnd)
            .collect()
    }
    /// Apply the wParam/lParam of this window's registered SHELLHOOK message.
    /// Unknown events and windows that do not qualify for the snapshot return None.
    pub fn handle_shell_message(&mut self, wparam: WPARAM, lparam: LPARAM) -> Option<Change> {
        let change = decode_shell(wparam, lparam)?;
        let _com = ComApartment::enter().ok();
        match change {
            Change::Destroyed(hwnd) => {
                self.windows.remove(&(hwnd.0 as usize))?;
            }
            Change::Created(hwnd) | Change::Activated(hwnd) | Change::Redraw(hwnd) => {
                match inspect_window(hwnd) {
                    Some(record) => {
                        self.windows.insert(hwnd.0 as usize, record);
                    }
                    None => {
                        self.windows.remove(&(hwnd.0 as usize))?;
                    }
                }
            }
        }
        Some(change)
    }
}

fn identity_matches(
    window: &RunningWindow,
    identity: &AppIdentity,
    normalized: Option<&str>,
) -> bool {
    if let Some(aumid) = &identity.aumid {
        return window.aumid.as_ref() == Some(aumid);
    }
    normalized.is_some() && window.normalized_image.as_deref() == normalized
}

fn live_record(window: &RunningWindow) -> bool {
    let mut pid = 0;
    unsafe {
        IsWindow(window.hwnd).as_bool()
            && IsWindowVisible(window.hwnd).as_bool()
            && GetWindowThreadProcessId(window.hwnd, Some(&mut pid)) != 0
            && pid == window.process_id
    }
}

struct Process(HANDLE);
impl Drop for Process {
    fn drop(&mut self) {
        unsafe {
            let _ = CloseHandle(self.0);
        }
    }
}

fn process_identity(pid: u32) -> (Option<PathBuf>, Option<String>) {
    let Ok(handle) = (unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }) else {
        return (None, None);
    };
    let process = Process(handle);
    let mut buffer = vec![0u16; 1024];
    let mut length = buffer.len() as u32;
    let mut query_ok = unsafe {
        QueryFullProcessImageNameW(
            process.0,
            PROCESS_NAME_WIN32,
            PWSTR(buffer.as_mut_ptr()),
            &mut length,
        )
    }
    .is_ok();
    if !query_ok {
        buffer.resize(32768, 0);
        length = buffer.len() as u32;
        query_ok = unsafe {
            QueryFullProcessImageNameW(
                process.0,
                PROCESS_NAME_WIN32,
                PWSTR(buffer.as_mut_ptr()),
                &mut length,
            )
        }
        .is_ok();
    }
    let path = query_ok
        .then(|| PathBuf::from(String::from_utf16_lossy(&buffer[..length as usize])));
    let mut length = 0;
    let _ = unsafe { GetApplicationUserModelId(process.0, &mut length, PWSTR::null()) };
    let aumid = if (1..=32768).contains(&length) {
        let mut buffer = vec![0; length as usize];
        let result = unsafe {
            GetApplicationUserModelId(process.0, &mut length, PWSTR(buffer.as_mut_ptr()))
        };
        if result.0 == 0 {
            let end = buffer
                .iter()
                .position(|&value| value == 0)
                .unwrap_or(buffer.len());
            Some(String::from_utf16_lossy(&buffer[..end])).filter(|text| !text.is_empty())
        } else {
            None
        }
    } else {
        None
    };
    (path, aumid)
}

fn inspect_window(hwnd: HWND) -> Option<RunningWindow> {
    unsafe {
        if !IsWindow(hwnd).as_bool()
            || !IsWindowVisible(hwnd).as_bool()
            || hwnd == GetShellWindow()
            || hwnd == GetDesktopWindow()
        {
            return None;
        }
        if !GetWindow(hwnd, GW_OWNER).unwrap_or_default().0.is_null() {
            return None;
        }
        if GetWindowLongPtrW(hwnd, GWL_EXSTYLE) as u32 & (WS_EX_TOOLWINDOW.0 | WS_EX_NOACTIVATE.0)
            != 0
        {
            return None;
        }
        let mut cloaked = 0u32;
        let _ = DwmGetWindowAttribute(
            hwnd,
            DWMWA_CLOAKED,
            &mut cloaked as *mut _ as *mut _,
            std::mem::size_of_val(&cloaked) as u32,
        );
        if cloaked != 0 {
            return None;
        }
        let mut process_id = 0;
        GetWindowThreadProcessId(hwnd, Some(&mut process_id));
        let (image_path, process_aumid) = process_identity(process_id);
        let window_aumid = SHGetPropertyStoreForWindow::<_, IPropertyStore>(hwnd)
            .ok()
            .and_then(|store| property_aumid(&store));
        let length = GetWindowTextLengthW(hwnd).clamp(0, 8192) as usize;
        let mut text = vec![0; length + 1];
        let count = GetWindowTextW(hwnd, &mut text).max(0) as usize;
        let normalized_image = image_path.as_deref().map(normalize_path);
        Some(RunningWindow {
            hwnd,
            process_id,
            image_path,
            aumid: window_aumid.or(process_aumid),
            title: String::from_utf16_lossy(&text[..count]),
            normalized_image,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn aumid_is_authoritative_and_full_paths_do_not_match_unrelated_hosts() {
        let record = RunningWindow {
            hwnd: HWND::default(),
            process_id: 1,
            image_path: Some(PathBuf::from(r"C:\Windows\host.exe")),
            aumid: Some("Example!One".into()),
            title: String::new(),
            normalized_image: Some(r"c:\windows\host.exe".into()),
        };
        assert!(identity_matches(
            &record,
            &AppIdentity {
                image_path: None,
                aumid: Some("Example!One".into())
            },
            None
        ));
        assert!(!identity_matches(
            &record,
            &AppIdentity {
                image_path: record.image_path.clone(),
                aumid: Some("Example!Two".into())
            },
            Some(r"c:\windows\host.exe")
        ));
        assert!(!identity_matches(
            &record,
            &AppIdentity {
                image_path: None,
                aumid: Some("example!one".into())
            },
            None
        ));
        assert!(identity_matches(
            &record,
            &AppIdentity {
                image_path: record.image_path.clone(),
                aumid: None
            },
            Some(r"c:\windows\host.exe")
        ));
    }
}
