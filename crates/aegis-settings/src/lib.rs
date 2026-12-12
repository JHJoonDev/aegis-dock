//! Offline settings state and typed IPC, separate from the native WebView host.

pub mod icon_selection;
pub mod native_labels;

use aegis_core::config::{DockConfig, DockItem, ItemKind};
use serde::Deserialize;
use serde_json::Value;
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Icon path edited by a native picker.
#[derive(Debug, Clone, Copy, Default, Deserialize, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum IconField {
    /// Normal icon, also used for an empty Recycle Bin.
    #[default]
    Icon,
    /// Nonempty Recycle Bin icon.
    IconFull,
}

/// Accepted bridge messages; unknown operations are rejected by serde.
#[derive(Debug, Clone, Deserialize, PartialEq)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Message {
    /// Ask the host for its full initial state.
    Ready {},
    /// Change one existing configuration field using a dotted path.
    Set { path: String, value: Value },
    /// Insert a new shortcut or separator.
    AddItem { separator: bool },
    /// Edit one item without permitting identifier changes.
    EditItem {
        #[serde(deserialize_with = "item_id")]
        id: u64,
        field: String,
        value: Value,
    },
    /// Move an item to its final position.
    MoveItem {
        #[serde(deserialize_with = "item_id")]
        id: u64,
        to: usize,
    },
    /// Remove an item.
    RemoveItem {
        #[serde(deserialize_with = "item_id")]
        id: u64,
    },
    /// Open an owner-window native icon file picker; only the host may supply its result.
    BrowseIcon {
        #[serde(deserialize_with = "item_id")]
        id: u64,
        #[serde(default)]
        field: IconField,
    },
    /// Choose the shared starting folder for icon file pickers.
    BrowseIconDirectory {},
    /// Preview a read-only RocketDock import; absent path selects registry.
    PreviewImport { path: Option<PathBuf> },
    /// Back up the destination before replacing it with the import preview.
    ApplyImport {},
    /// Set the settings-window language.
    Language { language: String },
    /// Change Windows startup registration.
    Startup { enabled: bool },
    /// Validate and preflight a recorded global hotkey in the native host.
    CheckHotkey {
        value: Option<String>,
        request_id: u64,
    },
    /// Load a known embedded face from sibling aegis-dock.exe as a WebView font.
    LoadFont { id: String },
    /// Show or hide the configured vivid legacy skins in the picker.
    ShowHiddenSkins { show: bool },
    /// Request a screenshot from the optional self-test harness.
    Capture { page: String },
    /// Complete the optional smoke test after JS has rendered successfully.
    SmokeReady {},
    /// Refresh live read-only firewall state (Agent Audit, Git Guard, Cache GC).
    FirewallRefresh {},
    /// Dry-run preview of a safe opt-in agent permission hardening action.
    FirewallHardenPreview {
        action: aegis_audit::HardeningAction,
    },
    /// Apply a safe opt-in hardening action after creating a timestamped backup.
    FirewallHardenApply {
        action: aegis_audit::HardeningAction,
    },
    /// Choose a local Git repository folder via native picker to monitor with `aegis-gitguard`.
    FirewallAddRepo {},
    /// Remove a repository from the monitored `firewall.watched_repos` list.
    FirewallRemoveRepo { path: PathBuf },
    /// Preview or install `aegis-gitguard` pre-push wrapper on a repository.
    FirewallArmRepo { path: PathBuf, dry_run: bool },
    /// Preview or remove `aegis-gitguard` pre-push wrapper on a repository.
    FirewallDisarmRepo { path: PathBuf, dry_run: bool },
    /// Run a read-only redacted commit scan on a watched repository (`HEAD`).
    FirewallScanRepo { path: PathBuf },
    /// Run a read-only Cache GC dry-run preview.
    FirewallGcPreview { include_stage2: bool },
    /// Execute session-safe Cache GC (blocked fail-closed when active sessions exist).
    FirewallGcApply { include_stage2: bool },
    /// Save a quick `.git`-untouched Rewind snapshot for the active watched workspace.
    FirewallRewindSave {
        workspace: Option<PathBuf>,
        label: Option<String>,
    },
    /// Create a TimeMachine snapshot for the active watched workspace.
    FirewallTimemachineSnapshot {
        workspace: Option<PathBuf>,
        label: Option<String>,
    },
    /// Safely restore a TimeMachine snapshot (auto-captures `pre-restore-safety` first).
    FirewallTimemachineRestore {
        workspace: Option<PathBuf>,
        snapshot_id: String,
        #[serde(default)]
        rel_paths: Option<Vec<String>>,
        #[serde(default)]
        dry_run: bool,
    },
    /// Safely terminate an unprotected listening process by PID (blocks Protected Process Allowlist).
    FirewallPortwatchKill { pid: u32 },
}

/// Result the native host uses to update the document or schedule a save.
#[derive(Debug, Clone, PartialEq)]
pub enum Outcome {
    /// Push the complete state to the document.
    Refresh,
    /// A config or preference change is awaiting a debounced save.
    Changed,
    /// The import preview was updated.
    ImportPreview,
    /// A native-only command is handled outside the state model.
    Native,
}

#[derive(Clone)]
enum PendingChange {
    Message(Message),
    Add(DockItem),
    Move {
        id: u64,
        before: Option<u64>,
        fallback: usize,
    },
    Replace(Box<DockConfig>),
}

/// Editable model, including conflict-aware polling and import backup state.
pub struct SettingsState {
    /// Active dock settings.
    pub config: DockConfig,
    /// Destination used for all writes.
    pub path: PathBuf,
    /// Import data retained until the user applies it.
    pub import_preview: Option<DockConfig>,
    /// Last backup created by applying an import.
    pub last_backup: Option<PathBuf>,
    dirty_since: Option<Instant>,
    last_bytes: Option<Vec<u8>>,
    pending: Vec<PendingChange>,
}

impl SettingsState {
    /// Load the dock configuration, including its language preference.
    pub fn load(path: PathBuf) -> Result<Self, String> {
        let _ = DockConfig::migrate_default_if_needed(&path);
        let config = DockConfig::load(&path).map_err(|error| error.to_string())?;
        Ok(Self {
            config,
            // Poll once after loading, so a write between load and bookkeeping
            // cannot be mistaken for the version already shown in the window.
            last_bytes: None,
            path,
            import_preview: None,
            last_backup: None,
            dirty_since: None,
            pending: Vec::new(),
        })
    }

    /// Apply an IPC mutation transactionally, preserving the previous state on error.
    pub fn handle(&mut self, message: Message) -> Result<Outcome, String> {
        let mut change = PendingChange::Message(message.clone());
        match message {
            Message::Ready {} => return Ok(Outcome::Refresh),
            Message::BrowseIcon { id, field } => {
                icon_selection::initial_path(&self.config, id, field)?;
                return Ok(Outcome::Native);
            }
            Message::BrowseIconDirectory {} => return Ok(Outcome::Native),
            Message::Set { path, value } => {
                let value = if path == "behavior.hotkey_toggle" {
                    let value: Option<String> =
                        serde_json::from_value(value).map_err(|error| error.to_string())?;
                    serde_json::to_value(canonical_hotkey(value.as_deref())?)
                        .map_err(|error| error.to_string())?
                } else {
                    value
                };
                let mut document =
                    serde_json::to_value(&self.config).map_err(|error| error.to_string())?;
                let parts: Vec<_> = path.split('.').collect();
                if !(parts.first() == Some(&"appearance")
                    || parts.first() == Some(&"behavior")
                    || parts.first() == Some(&"firewall")
                    || (parts.len() == 1
                        && matches!(parts[0], "edge" | "monitor" | "icon_directory")))
                {
                    return Err("수정할 수 없는 설정 경로입니다.".into());
                }
                if parts.len() > 1
                    && !matches!(
                        value,
                        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_)
                    )
                {
                    return Err("설정은 개별 값으로 변경해 주세요.".into());
                }
                replace_existing(&mut document, &parts, value)?;
                let mut config: DockConfig =
                    serde_json::from_value(document).map_err(|error| error.to_string())?;
                config.validate();
                self.config = config;
            }
            Message::AddItem { separator } => {
                let item = if separator {
                    DockItem {
                        label: "구분선".into(),
                        kind: ItemKind::Separator,
                        ..DockItem::default()
                    }
                } else {
                    DockItem {
                        label: "새 바로가기".into(),
                        ..DockItem::default()
                    }
                };
                let id = self.config.add_item(item, None);
                change = PendingChange::Add(
                    self.config
                        .items
                        .iter()
                        .find(|item| item.id == id)
                        .unwrap()
                        .clone(),
                );
            }
            Message::EditItem { id, field, value } => {
                let index = self
                    .config
                    .items
                    .iter()
                    .position(|item| item.id == id)
                    .ok_or("항목을 찾지 못했습니다.")?;
                let mut item = self.config.items[index].clone();
                match field.as_str() {
                    "label" => item.label = string(value)?,
                    "icon" | "icon_full" => {
                        if field == "icon_full" && !item.is_recycle_bin() {
                            return Err(
                                "휴지통 항목에만 가득 찬 상태의 아이콘을 지정할 수 있습니다."
                                    .into(),
                            );
                        }
                        let value = string(value)?;
                        let path = (!value.is_empty()).then(|| PathBuf::from(value));
                        if field == "icon_full" {
                            item.icon_full = path;
                        } else {
                            item.icon = path;
                        }
                    }
                    "icon_index" => {
                        item.icon_index =
                            serde_json::from_value(value).map_err(|error| error.to_string())?
                    }
                    "icon_full_index" => {
                        if !item.is_recycle_bin() {
                            return Err(
                                "휴지통 항목에만 가득 찬 상태의 아이콘을 지정할 수 있습니다."
                                    .into(),
                            );
                        }
                        item.icon_full_index =
                            serde_json::from_value(value).map_err(|error| error.to_string())?
                    }
                    "open_running" => {
                        item.open_running =
                            serde_json::from_value(value).map_err(|error| error.to_string())?;
                    }
                    "target" | "args" | "workdir" => {
                        let value = string(value)?;
                        match &mut item.kind {
                            ItemKind::Shortcut {
                                target,
                                args,
                                workdir,
                            } => match field.as_str() {
                                "target" => *target = value,
                                "args" => *args = value,
                                _ => *workdir = value,
                            },
                            ItemKind::Separator => {
                                return Err("구분선에는 실행 대상을 지정할 수 없습니다.".into())
                            }
                        }
                    }
                    _ => return Err("수정할 수 없는 항목 필드입니다.".into()),
                }
                self.config.items[index] = item;
            }
            Message::MoveItem { id, to } => {
                if !self.config.move_item(id, to) {
                    return Err("항목을 찾지 못했습니다.".into());
                }
                let index = self
                    .config
                    .items
                    .iter()
                    .position(|item| item.id == id)
                    .unwrap();
                change = PendingChange::Move {
                    id,
                    before: self.config.items.get(index + 1).map(|item| item.id),
                    fallback: to,
                };
            }
            Message::RemoveItem { id } => {
                if !self.config.remove_item(id) {
                    return Err("항목을 찾지 못했습니다.".into());
                }
            }
            Message::PreviewImport { path } => {
                self.import_preview = Some(
                    match path {
                        Some(path) => aegis_compat::import_settings_from_ini(path),
                        None => aegis_compat::import_settings_from_registry(),
                    }
                    .map_err(|error| error.to_string())?,
                );
                return Ok(Outcome::ImportPreview);
            }
            Message::ApplyImport {} => {
                let config = self
                    .import_preview
                    .clone()
                    .ok_or("먼저 가져올 설정을 미리 확인해 주세요.")?;
                self.last_backup = backup(&self.path)?;
                self.config = config;
                self.config.validate();
                change = PendingChange::Replace(Box::new(self.config.clone()));
            }
            Message::Language { language } => {
                if !matches!(language.as_str(), "auto" | "ko" | "en") {
                    return Err("지원하지 않는 언어입니다.".into());
                }
                self.config.ui_language = language;
            }
            Message::FirewallRemoveRepo { path } => {
                self.config.firewall.watched_repos.retain(|p| p != &path);
            }
            Message::Startup { .. }
            | Message::CheckHotkey { .. }
            | Message::LoadFont { .. }
            | Message::ShowHiddenSkins { .. }
            | Message::Capture { .. }
            | Message::SmokeReady {}
            | Message::FirewallRefresh {}
            | Message::FirewallHardenPreview { .. }
            | Message::FirewallHardenApply { .. }
            | Message::FirewallAddRepo {}
            | Message::FirewallArmRepo { .. }
            | Message::FirewallDisarmRepo { .. }
            | Message::FirewallScanRepo { .. }
            | Message::FirewallGcPreview { .. }
            | Message::FirewallGcApply { .. }
            | Message::FirewallRewindSave { .. }
            | Message::FirewallTimemachineSnapshot { .. }
            | Message::FirewallTimemachineRestore { .. }
            | Message::FirewallPortwatchKill { .. } => return Ok(Outcome::Native),
        }
        self.dirty_since = Some(Instant::now());
        self.pending.push(change);
        Ok(Outcome::Changed)
    }

    /// Save when edits have been idle for 200ms, or immediately when forced.
    pub fn flush(&mut self, force: bool) -> Result<bool, String> {
        let Some(since) = self.dirty_since else {
            return Ok(false);
        };
        if !force && since.elapsed() < Duration::from_millis(200) {
            return Ok(false);
        }
        let mut replay_error = None;
        let config = DockConfig::update(&self.path, |latest| {
            if let Err(error) = replay_changes(latest, &self.pending) {
                replay_error = Some(error);
            }
        })
        .map_err(|error| error.to_string())?;
        if let Some(error) = replay_error {
            return Err(error);
        }
        self.config = config;
        // The lock has now been released. Polling compares decoded configs,
        // avoiding both missed remote writes and needless self-save refreshes.
        self.last_bytes = None;
        self.dirty_since = None;
        self.pending.clear();
        Ok(true)
    }

    /// Reload externally changed files when no unsaved edits are pending.
    /// Malformed updates leave the current document intact and are reported once.
    pub fn poll_external(&mut self) -> Result<bool, String> {
        if self.dirty_since.is_some() {
            return Ok(false);
        }
        let bytes = match fs::read(&self.path) {
            Ok(bytes) => Some(bytes),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(error) => return Err(error.to_string()),
        };
        if bytes == self.last_bytes {
            return Ok(false);
        }
        self.last_bytes = bytes;
        let config = DockConfig::load(&self.path).map_err(|error| error.to_string())?;
        let changed = config != self.config;
        self.config = config;
        Ok(changed)
    }
}

/// Validate and format a recorded shortcut using the shared, platform-independent parser.
/// Empty strings and None mean that the global hotkey is disabled.
pub fn canonical_hotkey(value: Option<&str>) -> Result<Option<String>, String> {
    value
        .filter(|value| !value.trim().is_empty())
        .map(|value| {
            aegis_core::hotkey::Hotkey::parse(value)
                .map(|key| key.to_string())
                .map_err(|error| error.to_string())
        })
        .transpose()
}

fn replay_changes(latest: &mut DockConfig, pending: &[PendingChange]) -> Result<(), String> {
    let mut replay = SettingsState {
        config: latest.clone(),
        path: PathBuf::new(),
        import_preview: None,
        last_backup: None,
        dirty_since: None,
        last_bytes: None,
        pending: Vec::new(),
    };
    let mut ids = HashMap::new();
    let mapped = |id: u64, ids: &HashMap<u64, u64>| ids.get(&id).copied().unwrap_or(id);
    for change in pending {
        match change {
            PendingChange::Add(item) => {
                let actual = replay.config.add_item(item.clone(), None);
                ids.insert(item.id, actual);
            }
            PendingChange::Replace(config) => {
                replay.config = (**config).clone();
                ids.clear();
            }
            PendingChange::Move {
                id,
                before,
                fallback,
            } => {
                let id = mapped(*id, &ids);
                let Some(from) = replay.config.items.iter().position(|item| item.id == id) else {
                    continue;
                };
                let to = match before {
                    Some(before) => replay
                        .config
                        .items
                        .iter()
                        .position(|item| item.id == mapped(*before, &ids))
                        .map(|index| index - usize::from(from < index))
                        .unwrap_or(*fallback),
                    None => usize::MAX,
                };
                replay.config.move_item(id, to);
            }
            PendingChange::Message(message) => {
                let mut message = message.clone();
                match &mut message {
                    Message::EditItem { id, field, .. } => {
                        *id = mapped(*id, &ids);
                        let Some(item) = replay.config.items.iter().find(|item| item.id == *id)
                        else {
                            continue;
                        };
                        // A concurrent deletion or kind change takes precedence;
                        // an old editor must not recreate or repurpose that item.
                        if matches!(item.kind, ItemKind::Separator)
                            && matches!(field.as_str(), "target" | "args" | "workdir")
                        {
                            continue;
                        }
                    }
                    Message::RemoveItem { id } => {
                        *id = mapped(*id, &ids);
                        if !replay.config.items.iter().any(|item| item.id == *id) {
                            continue;
                        }
                    }
                    _ => {}
                }
                replay.handle(message)?;
            }
        }
    }
    *latest = replay.config;
    Ok(())
}

fn string(value: Value) -> Result<String, String> {
    value
        .as_str()
        .map(str::to_owned)
        .ok_or_else(|| "문자열 값을 입력해 주세요.".into())
}

fn item_id<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<u64, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Id {
        Integer(u64),
        Text(String),
    }
    match Id::deserialize(deserializer)? {
        Id::Integer(id) => Ok(id),
        Id::Text(id) => id.parse().map_err(serde::de::Error::custom),
    }
}

/// Encode IDs as decimal strings so JavaScript preserves the entire `u64` range.
pub fn javascript_payload(mut value: Value) -> String {
    fn convert(value: &mut Value) {
        match value {
            Value::Object(fields) => {
                for (key, value) in fields {
                    if key == "id" && value.is_u64() {
                        *value = Value::String(value.as_u64().unwrap().to_string());
                    } else {
                        convert(value);
                    }
                }
            }
            Value::Array(values) => {
                for value in values {
                    convert(value);
                }
            }
            _ => {}
        }
    }
    convert(&mut value);
    value.to_string()
}

fn replace_existing(document: &mut Value, path: &[&str], value: Value) -> Result<(), String> {
    let Some((first, rest)) = path.split_first() else {
        return Err("비어 있는 설정 경로입니다.".into());
    };
    let target = document
        .get_mut(*first)
        .ok_or("알 수 없는 설정 경로입니다.")?;
    if rest.is_empty() {
        *target = value;
        Ok(())
    } else {
        replace_existing(target, rest, value)
    }
}

fn backup(path: &Path) -> Result<Option<PathBuf>, String> {
    let bytes = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.to_string()),
    };
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|error| error.to_string())?
        .as_nanos();
    let mut name = path
        .file_name()
        .ok_or("설정 파일 이름이 없습니다.")?
        .to_os_string();
    name.push(format!(".{stamp}.bak"));
    let backup_path = path.with_file_name(name);
    use std::io::Write;
    fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(&backup_path)
        .and_then(|mut file| {
            file.write_all(&bytes)?;
            file.sync_all()
        })
        .map_err(|error| error.to_string())?;
    Ok(Some(backup_path))
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TestState(SettingsState);
    impl TestState {
        fn new() -> Self {
            let stamp = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let path =
                std::env::temp_dir().join(format!("aegis-settings-{}-{stamp}", std::process::id()));
            fs::create_dir(&path).unwrap();
            Self(SettingsState::load(path.join("config.toml")).unwrap())
        }
    }
    impl Drop for TestState {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(self.0.path.parent().unwrap());
        }
    }

    #[test]
    fn typed_ipc_and_transactional_config_mapping() {
        let mut state = TestState::new();
        let message: Message =
            serde_json::from_str(r#"{"kind":"set","path":"appearance.label.size","value":30}"#)
                .unwrap();
        assert_eq!(state.0.handle(message).unwrap(), Outcome::Changed);
        assert_eq!(state.0.config.appearance.label_size, 30.0);
        let before = state.0.config.clone();
        assert!(state
            .0
            .handle(Message::Set {
                path: "appearance.icon_size".into(),
                value: Value::String("bad".into())
            })
            .is_err());
        assert!(state
            .0
            .handle(Message::Set {
                path: "version".into(),
                value: 2.into()
            })
            .is_err());
        assert_eq!(state.0.config, before);
        assert!(serde_json::from_str::<Message>(r#"{"kind":"execute","command":"no"}"#).is_err());
        assert!(serde_json::from_str::<Message>(r#"{"kind":"ready","extra":true}"#).is_err());
        let message: Message =
            serde_json::from_str(r#"{"kind":"remove_item","id":"18446744073709551615"}"#).unwrap();
        assert_eq!(message, Message::RemoveItem { id: u64::MAX });
        let encoded = javascript_payload(serde_json::json!({"items":[{"id":u64::MAX}]}));
        assert!(encoded.contains("\"18446744073709551615\""));
    }

    #[test]
    fn reserve_space_typed_ipc_round_trip_rejects_invalid_values_and_merges_remote_edits() {
        let mut state = TestState::new();
        assert!(state.0.config.behavior.reserve_space);
        let set = |value| Message::Set {
            path: "behavior.reserve_space".into(),
            value,
        };
        state.0.handle(set(false.into())).unwrap();
        let previous = state.0.config.clone();
        for invalid in [Value::Null, "false".into(), 1.into()] {
            assert!(state.0.handle(set(invalid)).is_err());
            assert_eq!(state.0.config, previous);
        }
        DockConfig::update(&state.0.path, |remote| {
            remote.behavior.autohide = true;
            remote.appearance.icon_size = 81;
        })
        .unwrap();
        state.0.flush(true).unwrap();
        let stored = DockConfig::load(&state.0.path).unwrap();
        assert!(!stored.behavior.reserve_space);
        assert!(stored.behavior.autohide);
        assert_eq!(stored.appearance.icon_size, 81);
        state.0.handle(set(true.into())).unwrap();
        state.0.flush(true).unwrap();
        let stored = DockConfig::load(&state.0.path).unwrap();
        assert!(stored.behavior.reserve_space);
        assert!(
            stored.behavior.autohide,
            "auto-hide suspends reservation without clearing the stored preference"
        );
    }

    #[test]
    fn item_edit_reorder_and_save_round_trip() {
        let mut state = TestState::new();
        state
            .0
            .handle(Message::AddItem { separator: false })
            .unwrap();
        let id = state.0.config.items[0].id;
        state
            .0
            .handle(Message::EditItem {
                id,
                field: "target".into(),
                value: "C:\\example.exe".into(),
            })
            .unwrap();
        state
            .0
            .handle(Message::AddItem { separator: true })
            .unwrap();
        state.0.handle(Message::MoveItem { id, to: 1 }).unwrap();
        assert_eq!(state.0.config.items[1].id, id);
        assert!(state
            .0
            .handle(Message::EditItem {
                id,
                field: "id".into(),
                value: 77.into()
            })
            .is_err());
        state
            .0
            .handle(Message::Language {
                language: "en".into(),
            })
            .unwrap();
        assert!(!state.0.flush(false).unwrap());
        assert!(state.0.flush(true).unwrap());
        let loaded = SettingsState::load(state.0.path.clone()).unwrap();
        assert_eq!(loaded.config, state.0.config);
        assert_eq!(loaded.config.ui_language, "en");
        state.0.handle(Message::RemoveItem { id }).unwrap();
        assert_eq!(state.0.config.items.len(), 1);
    }

    #[test]
    fn imports_require_preview_and_create_exact_backup() {
        let mut state = TestState::new();
        assert!(state.0.handle(Message::ApplyImport {}).is_err());
        fs::write(&state.0.path, "edge = 'Top'\n").unwrap();
        state.0.import_preview = Some(DockConfig::default());
        state.0.handle(Message::ApplyImport {}).unwrap();
        assert_eq!(
            fs::read_to_string(state.0.last_backup.as_ref().unwrap()).unwrap(),
            "edge = 'Top'\n"
        );
        state.0.flush(true).unwrap();
        assert_eq!(
            DockConfig::load(&state.0.path).unwrap().edge,
            aegis_core::config::Edge::Bottom
        );
    }

    #[test]
    fn external_reload_preserves_dirty_edits_and_rejects_invalid_files() {
        let mut state = TestState::new();
        fs::write(&state.0.path, "[appearance]\nicon_size = 70\n").unwrap();
        assert!(state.0.poll_external().unwrap());
        assert_eq!(state.0.config.appearance.icon_size, 70);
        state
            .0
            .handle(Message::Set {
                path: "appearance.icon_size".into(),
                value: 80.into(),
            })
            .unwrap();
        fs::write(&state.0.path, "[appearance]\nzoom_size = 140\n").unwrap();
        assert!(!state.0.poll_external().unwrap());
        state.0.flush(true).unwrap();
        assert_eq!(state.0.config.appearance.zoom_size, 140);
        fs::write(&state.0.path, "invalid TOML[[[").unwrap();
        assert!(state.0.poll_external().is_err());
        assert_eq!(state.0.config.appearance.icon_size, 80);
        assert!(!state.0.poll_external().unwrap());
    }

    #[test]
    fn pending_settings_replay_preserves_concurrent_fields_and_item_ids() {
        let mut state = TestState::new();
        state
            .0
            .handle(Message::Set {
                path: "appearance.icon_size".into(),
                value: 80.into(),
            })
            .unwrap();
        state
            .0
            .handle(Message::AddItem { separator: false })
            .unwrap();
        let local_id = state.0.config.items[0].id;
        state
            .0
            .handle(Message::EditItem {
                id: local_id,
                field: "label".into(),
                value: "local item".into(),
            })
            .unwrap();
        DockConfig::update(&state.0.path, |config| {
            config.behavior.autohide = true;
            config.add_item(
                DockItem {
                    label: "remote item".into(),
                    ..DockItem::default()
                },
                None,
            );
        })
        .unwrap();
        state.0.flush(true).unwrap();
        let config = DockConfig::load(&state.0.path).unwrap();
        assert_eq!(config.appearance.icon_size, 80);
        assert!(config.behavior.autohide);
        assert_eq!(config.items.len(), 2);
        assert_eq!(config.items[0].label, "remote item");
        assert_eq!(config.items[1].label, "local item");
        assert_ne!(config.items[0].id, config.items[1].id);
        assert!(!state.0.poll_external().unwrap());
    }

    #[test]
    fn stale_edits_cannot_revive_remotely_deleted_items_or_overwrite_malformed_config() {
        let mut state = TestState::new();
        let config = DockConfig::update(&state.0.path, |config| {
            config.add_item(DockItem::default(), None);
        })
        .unwrap();
        state.0.poll_external().unwrap();
        let id = config.items[0].id;
        state
            .0
            .handle(Message::EditItem {
                id,
                field: "label".into(),
                value: "stale edit".into(),
            })
            .unwrap();
        DockConfig::update(&state.0.path, |config| {
            config.remove_item(id);
        })
        .unwrap();
        state.0.flush(true).unwrap();
        assert!(state.0.config.items.is_empty());
        state
            .0
            .handle(Message::Set {
                path: "appearance.icon_size".into(),
                value: 80.into(),
            })
            .unwrap();
        fs::write(&state.0.path, "malformed[[[").unwrap();
        assert!(state.0.flush(true).is_err());
        assert_eq!(fs::read_to_string(&state.0.path).unwrap(), "malformed[[[");
        assert_eq!(state.0.pending.len(), 1);
    }

    #[test]
    fn reordering_anchors_preserve_concurrent_insertions_and_remote_item_edits() {
        let mut state = TestState::new();
        let original = DockConfig::update(&state.0.path, |config| {
            for label in ["a", "b", "c"] {
                config.add_item(
                    DockItem {
                        label: label.into(),
                        ..DockItem::default()
                    },
                    None,
                );
            }
        })
        .unwrap();
        state.0.poll_external().unwrap();
        let id = original.items[2].id;
        state.0.handle(Message::MoveItem { id, to: 0 }).unwrap();
        DockConfig::update(&state.0.path, |config| {
            config.items[1].label = "remote b".into();
            config.add_item(
                DockItem {
                    label: "remote insertion".into(),
                    ..DockItem::default()
                },
                Some(0),
            );
        })
        .unwrap();
        state.0.flush(true).unwrap();
        let labels: Vec<_> = state
            .0
            .config
            .items
            .iter()
            .map(|item| item.label.as_str())
            .collect();
        assert_eq!(labels, ["remote insertion", "c", "a", "remote b"]);
    }

    #[test]
    fn open_running_global_and_per_item_overrides_persist_with_correct_types() {
        let mut state = TestState::new();
        state
            .0
            .handle(Message::Set {
                path: "behavior.open_running".into(),
                value: false.into(),
            })
            .unwrap();
        state
            .0
            .handle(Message::AddItem { separator: false })
            .unwrap();
        let id = state.0.config.items[0].id;
        for value in [Some(false), Some(true), None] {
            state
                .0
                .handle(Message::EditItem {
                    id,
                    field: "open_running".into(),
                    value: serde_json::to_value(value).unwrap(),
                })
                .unwrap();
            state.0.flush(true).unwrap();
            let config = DockConfig::load(&state.0.path).unwrap();
            assert!(!config.behavior.open_running);
            assert_eq!(config.items[0].open_running, value);
        }
        let before = state.0.config.clone();
        assert!(state
            .0
            .handle(Message::EditItem {
                id,
                field: "open_running".into(),
                value: "false".into()
            })
            .is_err());
        assert_eq!(before, state.0.config);
    }

    #[test]
    fn hotkey_messages_use_core_parser_and_reject_invalid_edits() {
        let mut state = TestState::new();
        assert_eq!(
            canonical_hotkey(Some("control + alt + r")).unwrap(),
            Some("Ctrl+Alt+R".into())
        );
        assert_eq!(canonical_hotkey(Some("  ")).unwrap(), None);
        assert!(canonical_hotkey(Some("Ctrl+Ctrl+R")).is_err());
        let message: Message =
            serde_json::from_str(r#"{"kind":"check_hotkey","value":"Ctrl+Alt+R","request_id":1}"#)
                .unwrap();
        assert_eq!(state.0.handle(message).unwrap(), Outcome::Native);
        assert_eq!(state.0.config.behavior.hotkey_toggle, None);
        state
            .0
            .handle(Message::Set {
                path: "behavior.hotkey_toggle".into(),
                value: "control+alt+r".into(),
            })
            .unwrap();
        let before = state.0.config.clone();
        assert!(state
            .0
            .handle(Message::Set {
                path: "behavior.hotkey_toggle".into(),
                value: "Ctrl+unknown".into()
            })
            .is_err());
        assert_eq!(before, state.0.config);
        state.0.flush(true).unwrap();
        assert_eq!(
            DockConfig::load(&state.0.path)
                .unwrap()
                .behavior
                .hotkey_toggle,
            Some("Ctrl+Alt+R".into())
        );
    }

    #[test]
    fn firewall_v03_fields_round_trip_and_clamp_ledger_days() {
        let mut state = TestState::new();
        assert!(state.0.config.firewall.block_billing_media_api);
        assert!(state.0.config.firewall.block_model_weights);
        assert_eq!(state.0.config.firewall.ledger_days, 30);

        state
            .0
            .handle(Message::Set {
                path: "firewall.block_billing_media_api".into(),
                value: false.into(),
            })
            .unwrap();
        state
            .0
            .handle(Message::Set {
                path: "firewall.block_model_weights".into(),
                value: false.into(),
            })
            .unwrap();
        state
            .0
            .handle(Message::Set {
                path: "firewall.ledger_days".into(),
                value: 180.into(),
            })
            .unwrap();
        state.0.flush(true).unwrap();

        let stored = DockConfig::load(&state.0.path).unwrap();
        assert!(!stored.firewall.block_billing_media_api);
        assert!(!stored.firewall.block_model_weights);
        assert_eq!(stored.firewall.ledger_days, 90);
    }
}
