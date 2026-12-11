use crate::identity::aumid_from_target;
use std::path::{Path, PathBuf};
use windows::core::{Interface, PCWSTR, PWSTR};
use windows::Win32::{
    Foundation::RPC_E_CHANGED_MODE,
    Storage::EnhancedStorage::PKEY_AppUserModel_ID,
    System::{
        Com::{
            CoCreateInstance, CoInitializeEx, CoTaskMemFree, CoUninitialize, IPersistFile,
            StructuredStorage::PropVariantToStringAlloc, CLSCTX_INPROC_SERVER,
            COINIT_APARTMENTTHREADED, STGM_READ,
        },
        Environment::ExpandEnvironmentStringsW,
    },
    UI::Shell::{
        IShellLinkW, PropertiesSystem::IPropertyStore, SHGetNameFromIDList, ShellLink,
        SIGDN_DESKTOPABSOLUTEPARSING, SLGP_RAWPATH,
    },
};

/// Executable path and/or packaged application identity resolved from a launch target.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AppIdentity {
    /// Resolved executable path; namespace-only targets may have no file path.
    pub image_path: Option<PathBuf>,
    /// AppUserModelID from an AppsFolder target or shortcut property, when available.
    pub aumid: Option<String>,
}

pub(super) struct ComApartment(bool);
impl ComApartment {
    pub(super) fn enter() -> windows::core::Result<Self> {
        let result = unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED) };
        if result == RPC_E_CHANGED_MODE {
            Ok(Self(false))
        } else {
            result.ok()?;
            Ok(Self(true))
        }
    }
}
impl Drop for ComApartment {
    fn drop(&mut self) {
        if self.0 {
            unsafe {
                CoUninitialize();
            }
        }
    }
}

pub(super) fn wide(text: &std::ffi::OsStr) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    text.encode_wide().chain(Some(0)).collect()
}

fn string_from_owned_wide(value: PWSTR) -> Option<String> {
    if value.is_null() {
        return None;
    }
    let text = unsafe { value.to_string().ok() };
    unsafe {
        CoTaskMemFree(Some(value.0.cast()));
    }
    text.filter(|text| !text.is_empty())
}

pub(super) fn property_aumid(store: &IPropertyStore) -> Option<String> {
    let value = unsafe { store.GetValue(&PKEY_AppUserModel_ID).ok()? };
    let text = unsafe { PropVariantToStringAlloc(&value).ok()? };
    string_from_owned_wide(text)
}

fn expanded(text: &str) -> PathBuf {
    let source: Vec<_> = text.encode_utf16().chain(Some(0)).collect();
    let length = unsafe { ExpandEnvironmentStringsW(PCWSTR(source.as_ptr()), None) };
    if length == 0 || length > 32768 {
        return PathBuf::from(text);
    }
    let mut buffer = vec![0; length as usize];
    let copied = unsafe { ExpandEnvironmentStringsW(PCWSTR(source.as_ptr()), Some(&mut buffer)) };
    if copied == 0 || copied > length {
        return PathBuf::from(text);
    }
    PathBuf::from(String::from_utf16_lossy(
        &buffer[..copied.saturating_sub(1) as usize],
    ))
}

/// Resolve a file target or `.lnk` without invoking it or displaying shell UI.
///
/// Shortcut arguments do not affect process matching. AppsFolder and `aumid:`
/// strings produce an AUMID. Some packaged/hosted windows expose no AUMID;
/// those cannot reliably match a package-only shortcut by filename alone.
pub fn resolve_target(target: &Path) -> windows::core::Result<AppIdentity> {
    let text = target.to_string_lossy();
    if let Some(aumid) = aumid_from_target(&text) {
        return Ok(AppIdentity {
            image_path: None,
            aumid: Some(aumid),
        });
    }
    let target = expanded(text.trim().trim_matches('"'));
    if !target
        .extension()
        .is_some_and(|extension| extension.eq_ignore_ascii_case("lnk"))
    {
        return Ok(AppIdentity {
            image_path: Some(target),
            aumid: None,
        });
    }
    let _com = ComApartment::enter()?;
    let link: IShellLinkW = unsafe { CoCreateInstance(&ShellLink, None, CLSCTX_INPROC_SERVER)? };
    let persistent: IPersistFile = link.cast()?;
    let path = wide(target.as_os_str());
    unsafe {
        persistent.Load(PCWSTR(path.as_ptr()), STGM_READ)?;
    }
    let aumid = link
        .cast::<IPropertyStore>()
        .ok()
        .and_then(|store| property_aumid(&store));
    let mut buffer = vec![0u16; 32768];
    let path = unsafe { link.GetPath(&mut buffer, std::ptr::null_mut(), SLGP_RAWPATH.0 as u32) };
    let length = buffer
        .iter()
        .position(|&value| value == 0)
        .unwrap_or(buffer.len());
    if path.is_ok() && length > 0 {
        return Ok(AppIdentity {
            image_path: Some(expanded(&String::from_utf16_lossy(&buffer[..length]))),
            aumid,
        });
    }
    // Packaged shortcuts often carry an AppsFolder PIDL rather than GetPath data.
    let parsed = unsafe { link.GetIDList() }.ok().and_then(|pidl| {
        if pidl.is_null() {
            return None;
        }
        let name = unsafe { SHGetNameFromIDList(pidl, SIGDN_DESKTOPABSOLUTEPARSING) }
            .ok()
            .and_then(string_from_owned_wide);
        unsafe {
            CoTaskMemFree(Some(pidl.cast()));
        }
        name
    });
    Ok(AppIdentity {
        image_path: None,
        aumid: aumid.or_else(|| parsed.as_deref().and_then(aumid_from_target)),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn resolves_synthetic_shortcut_and_explicit_app_identity() {
        let _com = ComApartment::enter().unwrap();
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root =
            std::env::temp_dir().join(format!("aegis-win-shortcut-{}-{stamp}", std::process::id()));
        std::fs::create_dir(&root).unwrap();
        struct Fixture(PathBuf);
        impl Drop for Fixture {
            fn drop(&mut self) {
                let _ = std::fs::remove_file(self.0.join("sample.lnk"));
                let _ = std::fs::remove_file(self.0.join("Synthetic App.exe"));
                let _ = std::fs::remove_dir(&self.0);
            }
        }
        let fixture = Fixture(root);
        let target = fixture.0.join("Synthetic App.exe");
        std::fs::write(&target, b"synthetic test file; never executed").unwrap();
        let shortcut = fixture.0.join("sample.lnk");
        let link: IShellLinkW =
            unsafe { CoCreateInstance(&ShellLink, None, CLSCTX_INPROC_SERVER).unwrap() };
        let wide_target = wide(target.as_os_str());
        let wide_shortcut = wide(shortcut.as_os_str());
        unsafe {
            link.SetPath(PCWSTR(wide_target.as_ptr())).unwrap();
        }
        let persistent: IPersistFile = link.cast().unwrap();
        unsafe {
            persistent
                .Save(PCWSTR(wide_shortcut.as_ptr()), true)
                .unwrap();
        }
        let resolved = resolve_target(&shortcut).unwrap();
        assert!(crate::paths_match(
            resolved.image_path.as_deref().unwrap(),
            &target
        ));
        assert_eq!(
            resolve_target(Path::new("aumid:Example.Synthetic!Main"))
                .unwrap()
                .aumid,
            Some("Example.Synthetic!Main".into())
        );
    }
}
