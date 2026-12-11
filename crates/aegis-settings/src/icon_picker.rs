//! Owner-modal Explorer file dialog. All COM objects remain on the calling UI thread.
use std::path::{Path, PathBuf};
use windows::{
    core::{w, HRESULT, PCWSTR, PWSTR},
    Win32::{
        Foundation::{ERROR_CANCELLED, HWND},
        System::Com::{
            CoCreateInstance, CoInitializeEx, CoTaskMemFree, CoUninitialize, CLSCTX_INPROC_SERVER,
            COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE,
        },
        UI::Shell::{
            Common::COMDLG_FILTERSPEC, FileOpenDialog, IFileOpenDialog, IShellItem,
            SHCreateItemFromParsingName, FOS_DONTADDTORECENT, FOS_FILEMUSTEXIST,
            FOS_FORCEFILESYSTEM, FOS_FORCEPREVIEWPANEON, FOS_NOCHANGEDIR, FOS_PATHMUSTEXIST,
            FOS_PICKFOLDERS, SIGDN_FILESYSPATH,
        },
    },
};

struct Apartment;
impl Apartment {
    fn enter() -> windows::core::Result<Self> {
        // S_FALSE also increments COM's initialization count and must be balanced.
        unsafe {
            CoInitializeEx(None, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE).ok()?;
        }
        Ok(Self)
    }
}
impl Drop for Apartment {
    fn drop(&mut self) {
        unsafe {
            CoUninitialize();
        }
    }
}

struct ShellString(PWSTR);
impl Drop for ShellString {
    fn drop(&mut self) {
        unsafe {
            CoTaskMemFree(Some(self.0 .0 as *const std::ffi::c_void));
        }
    }
}

/// Call only from the settings event-loop thread. Never passes COM interfaces across threads.
pub fn choose(
    owner: HWND,
    initial: Option<&Path>,
    korean: bool,
) -> Result<Option<PathBuf>, String> {
    unsafe { choose_inner(owner, initial, korean, false) }.map_err(|error| {
        if korean {
            format!("아이콘 선택기를 열 수 없습니다. ({error})")
        } else {
            format!("Unable to select an icon file. ({error})")
        }
    })
}

/// Choose the shared icon folder on the same owner-window UI thread.
pub fn choose_directory(
    owner: HWND,
    initial: Option<&Path>,
    korean: bool,
) -> Result<Option<PathBuf>, String> {
    unsafe { choose_inner(owner, initial, korean, true) }.map_err(|error| {
        if korean {
            format!("아이콘 폴더를 선택할 수 없습니다. ({error})")
        } else {
            format!("Unable to select an icon folder. ({error})")
        }
    })
}

unsafe fn choose_inner(
    owner: HWND,
    initial: Option<&Path>,
    korean: bool,
    directory: bool,
) -> windows::core::Result<Option<PathBuf>> {
    // Declared first so all dialog/shell interfaces are released before COM is uninitialized.
    let _apartment = Apartment::enter()?;
    let dialog: IFileOpenDialog =
        unsafe { CoCreateInstance(&FileOpenDialog, None, CLSCTX_INPROC_SERVER)? };
    let filters = [
        COMDLG_FILTERSPEC {
            pszName: if korean {
                w!("지원되는 아이콘 파일")
            } else {
                w!("Supported icon files")
            },
            pszSpec: w!("*.ico;*.png;*.bmp;*.jpg;*.jpeg;*.exe;*.dll"),
        },
        COMDLG_FILTERSPEC {
            pszName: if korean {
                w!("아이콘 및 이미지")
            } else {
                w!("Icons and images")
            },
            pszSpec: w!("*.ico;*.png;*.bmp;*.jpg;*.jpeg"),
        },
        COMDLG_FILTERSPEC {
            pszName: if korean {
                w!("프로그램 및 아이콘 라이브러리")
            } else {
                w!("Programs and icon libraries")
            },
            pszSpec: w!("*.exe;*.dll"),
        },
    ];
    unsafe {
        if !directory {
            dialog.SetFileTypes(&filters)?;
            dialog.SetFileTypeIndex(1)?;
        }
        dialog.SetTitle(if directory && korean {
            w!("아이콘 선택 폴더")
        } else if directory {
            w!("Icon selection folder")
        } else if korean {
            w!("아이콘 선택")
        } else {
            w!("Choose an icon")
        })?;
        dialog.SetOkButtonLabel(if korean { w!("선택") } else { w!("Select") })?;
        dialog.SetOptions(
            dialog.GetOptions()?
                | FOS_FORCEFILESYSTEM
                | if directory {
                    FOS_PICKFOLDERS
                } else {
                    FOS_FILEMUSTEXIST | FOS_FORCEPREVIEWPANEON
                }
                | FOS_PATHMUSTEXIST
                | FOS_NOCHANGEDIR
                | FOS_DONTADDTORECENT,
        )?;
    }
    if let Some(initial) = initial {
        let folder = if initial.is_dir() {
            Some(initial)
        } else {
            initial.parent()
        };
        if let Some(folder) = folder
            .filter(|folder| folder.is_dir())
            .and_then(|folder| std::path::absolute(folder).ok())
        {
            use std::os::windows::ffi::OsStrExt;
            let wide: Vec<u16> = folder.as_os_str().encode_wide().chain(Some(0)).collect();
            if let Ok(folder) = unsafe {
                SHCreateItemFromParsingName::<_, _, IShellItem>(PCWSTR(wide.as_ptr()), None)
            } {
                // A disconnected/restricted initial folder must not prevent browsing elsewhere.
                let _ = unsafe { dialog.SetFolder(&folder) };
            }
        }
        if !directory && initial.is_file() {
            if let Some(name) = initial.file_name() {
                use std::os::windows::ffi::OsStrExt;
                let wide: Vec<u16> = name.encode_wide().chain(Some(0)).collect();
                let _ = unsafe { dialog.SetFileName(PCWSTR(wide.as_ptr())) };
            }
        }
    }
    match unsafe { dialog.Show(Some(owner)) } {
        Ok(()) => {}
        Err(error) if error.code() == HRESULT::from_win32(ERROR_CANCELLED.0) => return Ok(None),
        Err(error) => return Err(error),
    }
    let item = unsafe { dialog.GetResult()? };
    let path = ShellString(unsafe { item.GetDisplayName(SIGDN_FILESYSPATH)? });
    let path = unsafe { path.0.to_string()? };
    Ok(Some(PathBuf::from(path)))
}
