//! Platform-independent validation and transactional mutations for native icon selection.
use crate::{IconField, Message, SettingsState};
use aegis_core::config::{DockConfig, DockItem, ItemKind};
use serde_json::json;
use std::path::{Path, PathBuf};

fn editable_item(config: &DockConfig, id: u64, field: IconField) -> Result<&DockItem, String> {
    let item = config
        .items
        .iter()
        .find(|item| item.id == id)
        .ok_or("항목을 찾지 못했습니다.")?;
    if matches!(item.kind, ItemKind::Separator) {
        return Err("구분선에는 아이콘을 지정할 수 없습니다.".into());
    }
    if field == IconField::IconFull && !item.is_recycle_bin() {
        return Err("휴지통 항목에만 가득 찬 상태의 아이콘을 지정할 수 있습니다.".into());
    }
    Ok(item)
}

/// Existing renderer image decoders plus its EXE/DLL resource-icon extraction path.
pub fn supported_icon_file(path: &Path) -> bool {
    path.extension()
        .and_then(|value| value.to_str())
        .is_some_and(|extension| {
            matches!(
                extension.to_ascii_lowercase().as_str(),
                "ico" | "png" | "bmp" | "jpg" | "jpeg" | "exe" | "dll"
            )
        })
}

/// Prefer the shared folder, then the current icon and finally a valid shortcut target.
pub fn initial_path(
    config: &DockConfig,
    id: u64,
    field: IconField,
) -> Result<Option<PathBuf>, String> {
    let item = editable_item(config, id, field)?;
    if let Some(folder) = config.icon_directory.as_ref().filter(|path| path.is_dir()) {
        return Ok(Some(folder.clone()));
    }
    let icon = match field {
        IconField::Icon => item.icon.as_ref(),
        IconField::IconFull => item.icon_full.as_ref().or(item.icon.as_ref()),
    };
    if let Some(path) = icon.filter(|path| path.is_file() || path.is_dir()) {
        return Ok(Some(path.clone()));
    }
    if let ItemKind::Shortcut { target, .. } = &item.kind {
        let path = Path::new(target);
        if path.is_file() || path.is_dir() {
            return Ok(Some(path.to_owned()));
        }
    }
    Ok(None)
}

/// Queue both fields in the normal mutation journal. None is cancellation and queues nothing.
/// flush(true) in the host commits the pair under the existing cross-process config lock.
pub fn apply_selection(
    state: &mut SettingsState,
    id: u64,
    field: IconField,
    selection: Option<PathBuf>,
) -> Result<bool, String> {
    editable_item(&state.config, id, field)?;
    let Some(path) = selection else {
        return Ok(false);
    };
    if !supported_icon_file(&path) {
        return Err("ICO, PNG, BMP, JPG, JPEG, EXE 또는 DLL 파일을 선택해 주세요.".into());
    }
    if !path.is_file() {
        return Err("선택한 아이콘 파일을 찾을 수 없습니다.".into());
    }
    let path = std::path::absolute(path).map_err(|error| error.to_string())?;
    let path = path
        .to_str()
        .ok_or("선택한 파일의 경로를 처리할 수 없습니다.")?;
    state.handle(Message::EditItem {
        id,
        field: match field {
            IconField::Icon => "icon",
            IconField::IconFull => "icon_full",
        }
        .into(),
        value: json!(path),
    })?;
    // The ID cannot change between these two UI-thread operations. A new file starts at its default icon.
    state.handle(Message::EditItem {
        id,
        field: match field {
            IconField::Icon => "icon_index",
            IconField::IconFull => "icon_full_index",
        }
        .into(),
        value: json!(0),
    })?;
    Ok(true)
}
