use crate::graphics::{bitmap_info, Dib};
use aegis_core::config::{DockItem, ItemKind};
use windows::{
    core::*,
    Win32::{
        Foundation::*,
        Graphics::Gdi::*,
        Storage::FileSystem::*,
        UI::{Shell::*, WindowsAndMessaging::*},
    },
};

pub fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(Some(0)).collect()
}

/// Win32 MAKEINTRESOURCEW: integer resource names are encoded in the pointer value.
pub fn resource_id(id: u16) -> PCWSTR {
    PCWSTR(id as usize as *const u16)
}

struct OwnedIcon(HICON);
impl Drop for OwnedIcon {
    fn drop(&mut self) {
        unsafe {
            let _ = DestroyIcon(self.0);
        }
    }
}

pub unsafe fn launch(item: &DockItem) -> Result<Option<HANDLE>> {
    if let ItemKind::Shortcut {
        target,
        args,
        workdir,
    } = &item.kind
    {
        if target.eq_ignore_ascii_case("[Settings]") {
            aegis_app::settings::open();
            return Ok(None);
        }
        if target.eq_ignore_ascii_case("[RecycleBin]") {
            return execute_process("shell:RecycleBinFolder", args, workdir);
        }
        return execute_process(target, args, workdir);
    }
    Ok(None)
}

pub unsafe fn recycle_nonempty() -> bool {
    let mut info = SHQUERYRBINFO {
        cbSize: std::mem::size_of::<SHQUERYRBINFO>() as u32,
        ..Default::default()
    };
    SHQueryRecycleBinW(PCWSTR::null(), &mut info).is_ok() && info.i64NumItems > 0
}

pub unsafe fn empty_recycle_bin(owner: HWND) -> bool {
    SHEmptyRecycleBinW(owner, PCWSTR::null(), 0).is_ok()
}

pub fn alternate_icons(
    config: &aegis_core::config::DockConfig,
) -> std::collections::HashMap<u64, String> {
    let Ok(imported) = aegis_compat::import_settings_from_registry_with_extras() else {
        return Default::default();
    };
    config
        .items
        .iter()
        .filter_map(|item| {
            let source = imported.config.items.iter().find(|source| {
                source.id == item.id && source.icon == item.icon && source.kind == item.kind
            })?;
            let ItemKind::Shortcut { target, .. } = &source.kind else {
                return None;
            };
            if !target.eq_ignore_ascii_case("[RecycleBin]") {
                return None;
            }
            let index = u32::try_from(item.id.checked_sub(1)?).ok()?;
            let path = imported.extras.item(index).get("filename2")?.clone();
            (!path.is_empty()).then_some((item.id, path))
        })
        .collect()
}

pub unsafe fn execute(target: &str, args: &str, workdir: &str) -> Result<()> {
    if let Some(process) = execute_process(target, args, workdir)? {
        let _ = CloseHandle(process);
    }
    Ok(())
}

unsafe fn execute_process(target: &str, args: &str, workdir: &str) -> Result<Option<HANDLE>> {
    let target = wide(target);
    let args = wide(args);
    let workdir = wide(workdir);
    let mut info = SHELLEXECUTEINFOW {
        cbSize: std::mem::size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_NOCLOSEPROCESS | SEE_MASK_DOENVSUBST,
        lpVerb: w!("open"),
        lpFile: PCWSTR(target.as_ptr()),
        lpParameters: PCWSTR(args.as_ptr()),
        lpDirectory: if workdir.len() > 1 {
            PCWSTR(workdir.as_ptr())
        } else {
            PCWSTR::null()
        },
        nShow: SW_SHOWNORMAL.0,
        ..Default::default()
    };
    ShellExecuteExW(&mut info)?;
    Ok((!info.hProcess.is_invalid()).then_some(info.hProcess))
}

pub unsafe fn icon(path: &str, index: i32, explicit: bool) -> Option<image::RgbaImage> {
    let path = if path.eq_ignore_ascii_case("shell:RecycleBinFolder") {
        "::{645FF040-5081-101B-9F08-00AA002F954E}"
    } else {
        path
    };
    let resolved = if !std::path::Path::new(path).is_absolute() && !path.contains(':') {
        std::env::var_os("PATH")
            .and_then(|paths| {
                std::env::split_paths(&paths)
                    .map(|p| p.join(path))
                    .find(|p| p.is_file())
            })
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_else(|| path.into())
    } else {
        path.into()
    };
    let path = wide(&resolved);
    let shell_executable = std::path::Path::new(&resolved)
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("exe"));
    if !explicit || (index == 0 && shell_executable) {
        if let Ok(factory) =
            SHCreateItemFromParsingName::<_, _, IShellItemImageFactory>(PCWSTR(path.as_ptr()), None)
        {
            if let Ok(bitmap) = factory.GetImage(
                SIZE { cx: 256, cy: 256 },
                SIIGBF_ICONONLY | SIIGBF_BIGGERSIZEOK,
            ) {
                let result = bitmap_image(bitmap);
                let _ = DeleteObject(bitmap);
                if result.is_some() {
                    return result;
                }
            }
        }
    }
    let mut icon = HICON::default();
    if explicit {
        ExtractIconExW(PCWSTR(path.as_ptr()), index, Some(&mut icon), None, 1);
    } else {
        let mut info = SHFILEINFOW::default();
        SHGetFileInfoW(
            PCWSTR(path.as_ptr()),
            FILE_FLAGS_AND_ATTRIBUTES(0),
            Some(&mut info),
            std::mem::size_of::<SHFILEINFOW>() as u32,
            SHGFI_ICON | SHGFI_LARGEICON,
        );
        icon = info.hIcon;
    }
    if icon.is_invalid() {
        return None;
    }
    let icon = OwnedIcon(icon);
    let mut dib = Dib::new(256, 256).ok()?;
    dib.bytes().fill(0);
    let result = DrawIconEx(dib.dc, 0, 0, icon.0, 256, 256, 0, None, DI_NORMAL);
    result.ok()?;
    Some(bgra_image(dib.bytes().to_vec(), 256, 256))
}

unsafe fn bitmap_image(bitmap: HBITMAP) -> Option<image::RgbaImage> {
    let mut object = BITMAP::default();
    if GetObjectW(
        bitmap,
        std::mem::size_of::<BITMAP>() as i32,
        Some((&mut object as *mut BITMAP).cast()),
    ) == 0
    {
        return None;
    }
    let width = object.bmWidth;
    let height = object.bmHeight.abs();
    if width <= 0 || height <= 0 {
        return None;
    }
    let dc = CreateCompatibleDC(None);
    let mut info = bitmap_info(width, height);
    let mut pixels = vec![0u8; (width * height * 4) as usize];
    let lines = GetDIBits(
        dc,
        bitmap,
        0,
        height as u32,
        Some(pixels.as_mut_ptr().cast()),
        &mut info,
        DIB_RGB_COLORS,
    );
    let _ = DeleteDC(dc);
    if lines == 0 {
        return None;
    }
    Some(bgra_image(pixels, width as u32, height as u32))
}

fn bgra_image(mut bytes: Vec<u8>, width: u32, height: u32) -> image::RgbaImage {
    let no_alpha = bytes.as_chunks::<4>().0.iter().all(|p| p[3] == 0);
    for p in bytes.as_chunks_mut::<4>().0 {
        p.swap(0, 2);
        if no_alpha {
            p[3] = if p[..3].iter().any(|c| *c != 0) {
                255
            } else {
                0
            };
        } else if p[3] > 0 {
            for c in 0..3 {
                p[c] = ((p[c] as u32 * 255) / p[3] as u32).min(255) as u8;
            }
        }
    }
    image::RgbaImage::from_raw(width, height, bytes).unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn shell_bitmap_unpremultiplies_and_swaps_channels() {
        let image = bgra_image(vec![25, 50, 100, 128, 0, 0, 0, 0], 2, 1);
        assert_eq!(image.get_pixel(0, 0).0, [199, 99, 49, 128]);
        assert_eq!(image.get_pixel(1, 0).0, [0, 0, 0, 0]);
    }
    #[test]
    fn system_icons_are_available_at_high_resolution() {
        unsafe {
            use windows::Win32::System::Com::*;
            CoInitializeEx(None, COINIT_APARTMENTTHREADED).ok().unwrap();
            let icon = icon("explorer.exe", 0, false).expect("Explorer shell icon");
            assert!(icon.width() >= 48);
            assert!(icon.pixels().any(|p| p.0[3] > 0));
            let recycle =
                super::icon("shell:RecycleBinFolder", 0, false).expect("Recycle Bin shell icon");
            assert!(recycle.pixels().any(|p| p.0[3] > 0));
            CoUninitialize();
        }
    }
}
