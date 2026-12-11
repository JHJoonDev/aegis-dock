use std::path::Path;
use windows::{
    core::{Error, Result, PCWSTR},
    Win32::{
        Foundation::{FreeLibrary, E_FAIL, E_INVALIDARG, HANDLE, HMODULE},
        Graphics::Gdi::{AddFontMemResourceEx, RemoveFontMemResourceEx},
        System::LibraryLoader::{
            FindResourceW, GetModuleHandleW, LoadLibraryExW, LoadResource, LockResource,
            SizeofResource, LOAD_LIBRARY_AS_DATAFILE, LOAD_LIBRARY_AS_IMAGE_RESOURCE,
        },
    },
};
const RT_RCDATA: PCWSTR = PCWSTR(10usize as *const u16);

fn resource_id(id: &str) -> Result<Vec<u16>> {
    let (family_id, bold) = id
        .strip_suffix("_bold")
        .map(|id| (id, true))
        .unwrap_or((id, false));
    let known = crate::catalog()
        .iter()
        .any(|font| font.id == family_id && (!bold || font.has_bold));
    if !known {
        return Err(Error::new(E_INVALIDARG, "unknown bundled font face"));
    }
    Ok(id
        .to_ascii_uppercase()
        .encode_utf16()
        .chain(Some(0))
        .collect())
}

fn bytes(module: HMODULE, id: &str) -> Result<Vec<u8>> {
    let name = resource_id(id)?;
    unsafe {
        let resource = FindResourceW(module, PCWSTR(name.as_ptr()), RT_RCDATA);
        if resource.0.is_null() {
            return Err(Error::from_win32());
        }
        let size = SizeofResource(module, resource);
        if size == 0 {
            return Err(Error::new(E_FAIL, "empty font resource"));
        }
        let loaded = LoadResource(module, resource)?;
        let data = LockResource(loaded);
        if data.is_null() {
            return Err(Error::new(E_FAIL, "font resource cannot be read"));
        }
        Ok(std::slice::from_raw_parts(data.cast::<u8>(), size as usize).to_vec())
    }
}

/// Load one embedded face from the calling executable. Use `id_bold` for a bold face.
pub fn load_bytes_from_current_module(id: &str) -> Result<Vec<u8>> {
    let module = unsafe { GetModuleHandleW(None)? };
    bytes(module, id)
}

/// Read a face from another executable as data, without executing its entry point.
/// Font IDs select regular faces; append `_bold` for an available bold face.
pub fn load_bytes_from_module(exe_path: impl AsRef<Path>, id: &str) -> Result<Vec<u8>> {
    resource_id(id)?;
    use std::os::windows::ffi::OsStrExt;
    let path: Vec<_> = exe_path
        .as_ref()
        .as_os_str()
        .encode_wide()
        .chain(Some(0))
        .collect();
    struct Module(HMODULE);
    impl Drop for Module {
        fn drop(&mut self) {
            unsafe {
                let _ = FreeLibrary(self.0);
            }
        }
    }
    let module = Module(unsafe {
        LoadLibraryExW(
            PCWSTR(path.as_ptr()),
            None,
            LOAD_LIBRARY_AS_DATAFILE | LOAD_LIBRARY_AS_IMAGE_RESOURCE,
        )?
    });
    bytes(module.0, id)
}

/// Keep process-private GDI memory fonts registered until the guard is dropped.
/// GDI+ consumers should also load these bytes into their own PrivateFontCollection;
/// DirectWrite consumers need their custom collection/GDI interop path.
#[derive(Debug, Default)]
pub struct FontRegistration {
    handles: Vec<HANDLE>,
    loaded_ids: std::collections::HashSet<&'static str>,
}
impl FontRegistration {
    /// Number of regular/bold font memory images registered.
    pub fn len(&self) -> usize {
        self.handles.len()
    }
    /// Whether this guard owns no font memory images.
    pub fn is_empty(&self) -> bool {
        self.handles.is_empty()
    }

    /// Lazily register only the bundled font family matching `family_or_id`.
    ///
    /// System fonts (e.g., `Tahoma`, `Segoe UI`) return `Ok(false)` without allocating
    /// any GDI memory font images, keeping resident memory minimal.
    pub fn ensure_family_from_current_module(&mut self, family_or_id: &str) -> Result<bool> {
        let Some(font) = crate::catalog().iter().find(|info| {
            info.family.eq_ignore_ascii_case(family_or_id)
                || info.id.eq_ignore_ascii_case(family_or_id)
        }) else {
            return Ok(false);
        };
        if self.loaded_ids.contains(font.id) {
            return Ok(false);
        }
        let mut added = Vec::new();
        for suffix in ["", "_bold"] {
            if !suffix.is_empty() && !font.has_bold {
                continue;
            }
            let data = load_bytes_from_current_module(&format!("{}{suffix}", font.id))?;
            let mut count = 0;
            let handle = unsafe {
                AddFontMemResourceEx(
                    data.as_ptr().cast(),
                    data.len() as u32,
                    None,
                    std::ptr::addr_of_mut!(count),
                )
            };
            if handle.is_invalid() {
                for h in added {
                    unsafe {
                        let _ = RemoveFontMemResourceEx(h);
                    }
                }
                return Err(Error::new(E_FAIL, "bundled font registration failed"));
            }
            added.push(handle);
            if count == 0 {
                for h in added {
                    unsafe {
                        let _ = RemoveFontMemResourceEx(h);
                    }
                }
                return Err(Error::new(E_FAIL, "bundled font contains no faces"));
            }
        }
        self.handles.extend(added);
        self.loaded_ids.insert(font.id);
        Ok(true)
    }
}
impl Drop for FontRegistration {
    fn drop(&mut self) {
        for handle in self.handles.drain(..) {
            unsafe {
                let _ = RemoveFontMemResourceEx(handle);
            }
        }
    }
}

/// Register only the bundled family matching `family_or_id`, if any.
pub fn register_family_from_current_module(family_or_id: &str) -> Result<FontRegistration> {
    let mut registered = FontRegistration::default();
    registered.ensure_family_from_current_module(family_or_id)?;
    Ok(registered)
}

/// Register all bundled regular/bold RCDATA faces in this executable, privately to this process.
/// No files or system font registry entries are installed or changed.
pub fn register_from_current_module() -> Result<FontRegistration> {
    let mut registered = FontRegistration::default();
    for font in crate::catalog() {
        registered.ensure_family_from_current_module(font.id)?;
    }
    Ok(registered)
}
