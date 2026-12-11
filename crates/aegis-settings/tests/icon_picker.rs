use aegis_core::config::{DockConfig, DockItem, ItemKind};
use aegis_settings::{
    icon_selection::{apply_selection, initial_path, supported_icon_file},
    native_labels::window_title,
    IconField, Message, Outcome, SettingsState,
};
use serde_json::json;
use std::{
    fs,
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};

static NEXT: AtomicU64 = AtomicU64::new(0);
struct Fixture {
    root: PathBuf,
    state: SettingsState,
    id: u64,
}
impl Fixture {
    fn new() -> Self {
        let base = std::env::temp_dir().canonicalize().unwrap();
        let root = base.join(format!(
            "aegis-settings-icon-picker-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&root).unwrap();
        let mut config = DockConfig::default();
        let id = config.add_item(
            DockItem {
                label: "Synthetic shortcut".into(),
                kind: ItemKind::Shortcut {
                    target: "synthetic-target.exe".into(),
                    args: "--keep".into(),
                    workdir: String::new(),
                },
                icon_index: 9,
                ..DockItem::default()
            },
            None,
        );
        let path = root.join("config.toml");
        config.save(&path).unwrap();
        Self {
            root,
            state: SettingsState::load(path).unwrap(),
            id,
        }
    }
    fn file(&self, name: &str) -> PathBuf {
        let path = self.root.join(name);
        fs::write(
            &path,
            b"synthetic filesystem fixture; image decoding is the renderer's responsibility",
        )
        .unwrap();
        path
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        if let (Ok(path), Ok(base)) = (
            self.root.canonicalize(),
            std::env::temp_dir().canonicalize(),
        ) {
            if path.parent() == Some(base.as_path())
                && path
                    .file_name()
                    .unwrap_or_default()
                    .to_string_lossy()
                    .starts_with("aegis-settings-icon-picker-")
            {
                let _ = fs::remove_dir_all(path);
            }
        }
    }
}

#[test]
fn typed_picker_message_uses_existing_id_rules_without_a_caller_supplied_path() {
    let message: Message =
        serde_json::from_value(json!({"kind":"browse_icon", "id":"18446744073709551614"})).unwrap();
    assert_eq!(
        message,
        Message::BrowseIcon {
            id: u64::MAX - 1,
            field: IconField::Icon
        }
    );
    for value in [
        json!({"kind":"browse_icon","id":-1}),
        json!({"kind":"browse_icon","id":1.5}),
        json!({"kind":"browse_icon","id":1,"path":"not-accepted.png"}),
    ] {
        assert!(serde_json::from_value::<Message>(value).is_err());
    }
    let mut f = Fixture::new();
    assert_eq!(
        f.state
            .handle(Message::BrowseIcon {
                id: f.id,
                field: IconField::Icon
            })
            .unwrap(),
        Outcome::Native
    );
    assert!(!f.state.flush(true).unwrap());
    assert!(f
        .state
        .handle(Message::BrowseIcon {
            id: 999,
            field: IconField::Icon
        })
        .is_err());
}

#[test]
fn cancellation_is_a_noop_and_does_not_discard_prior_pending_edits() {
    let mut f = Fixture::new();
    let before = f.state.config.clone();
    let disk = fs::read(&f.state.path).unwrap();
    assert!(!apply_selection(&mut f.state, f.id, IconField::Icon, None).unwrap());
    assert_eq!(f.state.config, before);
    assert_eq!(fs::read(&f.state.path).unwrap(), disk);
    assert!(!f.state.flush(true).unwrap());
    f.state
        .handle(Message::EditItem {
            id: f.id,
            field: "label".into(),
            value: json!("Pending name"),
        })
        .unwrap();
    assert!(!apply_selection(&mut f.state, f.id, IconField::Icon, None).unwrap());
    assert!(f.state.flush(true).unwrap());
    assert_eq!(f.state.config.items[0].label, "Pending name");
    assert!(f.state.config.items[0].icon.is_none());
    assert_eq!(f.state.config.items[0].icon_index, 9);
}

#[test]
fn selected_path_and_default_index_merge_with_concurrent_settings() {
    let mut f = Fixture::new();
    let icon = f.file("synthetic.PNG");
    assert!(apply_selection(&mut f.state, f.id, IconField::Icon, Some(icon.clone())).unwrap());
    DockConfig::update(&f.state.path, |config| {
        config.appearance.icon_size = 80;
        config.items[0].label = "Remote rename".into();
        config.items[0].open_running = Some(true);
    })
    .unwrap();
    assert!(f.state.flush(true).unwrap());
    let persisted = DockConfig::load(&f.state.path).unwrap();
    assert_eq!(persisted.appearance.icon_size, 80);
    assert_eq!(persisted.items[0].id, f.id);
    assert_eq!(persisted.items[0].label, "Remote rename");
    assert_eq!(persisted.items[0].icon.as_deref(), Some(icon.as_path()));
    assert_eq!(persisted.items[0].icon_index, 0);
    assert_eq!(persisted.items[0].open_running, Some(true));
    assert!(
        matches!(&persisted.items[0].kind, ItemKind::Shortcut { args, .. } if args == "--keep")
    );
}

#[test]
fn deletion_while_the_modal_picker_is_open_is_not_undone() {
    let mut f = Fixture::new();
    let icon = f.file("synthetic.ico");
    initial_path(&f.state.config, f.id, IconField::Icon).unwrap();
    DockConfig::update(&f.state.path, |config| {
        config.remove_item(f.id);
    })
    .unwrap();
    apply_selection(&mut f.state, f.id, IconField::Icon, Some(icon)).unwrap();
    f.state.flush(true).unwrap();
    assert!(f.state.config.items.is_empty());
    assert!(DockConfig::load(&f.state.path).unwrap().items.is_empty());
}

#[test]
fn invalid_paths_ids_and_separators_never_queue_changes() {
    let mut f = Fixture::new();
    let valid = f.file("synthetic.bmp");
    let invalid = f.file("unsupported.svg");
    let before = f.state.config.clone();
    assert!(apply_selection(&mut f.state, 999, IconField::Icon, Some(valid)).is_err());
    assert!(apply_selection(&mut f.state, f.id, IconField::Icon, Some(invalid)).is_err());
    assert!(apply_selection(
        &mut f.state,
        f.id,
        IconField::Icon,
        Some(f.root.join("missing.png"))
    )
    .is_err());
    assert_eq!(f.state.config, before);
    assert!(!f.state.flush(true).unwrap());
    f.state.config.items[0].kind = ItemKind::Separator;
    assert!(initial_path(&f.state.config, f.id, IconField::Icon).is_err());
}

#[test]
fn initial_location_prefers_the_icon_then_valid_target() {
    let mut f = Fixture::new();
    let icon = f.file("current.jpg");
    let target = f.file("own.exe");
    f.state.config.items[0].icon = Some(icon.clone());
    f.state.config.items[0].kind = ItemKind::Shortcut {
        target: target.to_string_lossy().into_owned(),
        args: String::new(),
        workdir: String::new(),
    };
    assert_eq!(
        initial_path(&f.state.config, f.id, IconField::Icon).unwrap(),
        Some(icon)
    );
    f.state.config.items[0].icon = Some(f.root.join("absent.ico"));
    assert_eq!(
        initial_path(&f.state.config, f.id, IconField::Icon).unwrap(),
        Some(target)
    );
    f.state.config.items[0].icon = Some(f.root.clone());
    assert_eq!(
        initial_path(&f.state.config, f.id, IconField::Icon).unwrap(),
        Some(f.root.clone())
    );
}

#[test]
fn extensions_match_renderer_capabilities_and_native_titles_follow_language() {
    for name in [
        "a.ico", "a.PNG", "a.bmp", "a.jpg", "a.JPEG", "a.exe", "a.DLL",
    ] {
        assert!(supported_icon_file(Path::new(name)), "{name}");
    }
    for name in ["a.svg", "a.gif", "a.cmd", "a.png.exe.txt", "no-extension"] {
        assert!(!supported_icon_file(Path::new(name)), "{name}");
    }
    assert_eq!(window_title("ko", "en"), "AegisDock · 설정");
    assert_eq!(window_title("en", "ko"), "AegisDock · Settings");
    assert_eq!(window_title("auto", "ko"), "AegisDock · 설정");
    assert_eq!(window_title("auto", "en"), "AegisDock · Settings");
}

#[test]
fn shared_directory_overrides_existing_icons_and_survives_reload() {
    let mut f = Fixture::new();
    let old_icon = f.file("old.ico");
    f.state
        .handle(Message::EditItem {
            id: f.id,
            field: "icon".into(),
            value: json!(old_icon),
        })
        .unwrap();
    let folder = f.root.join("new-icons");
    fs::create_dir(&folder).unwrap();
    f.state
        .handle(Message::Set {
            path: "icon_directory".into(),
            value: json!(folder),
        })
        .unwrap();
    assert_eq!(
        initial_path(&f.state.config, f.id, IconField::Icon).unwrap(),
        Some(folder.clone())
    );
    f.state.flush(true).unwrap();
    let reloaded = DockConfig::load(&f.state.path).unwrap();
    assert_eq!(reloaded.icon_directory, Some(folder));
    f.state
        .handle(Message::Set {
            path: "icon_directory".into(),
            value: json!(f.root.join("missing-folder")),
        })
        .unwrap();
    assert_eq!(
        initial_path(&f.state.config, f.id, IconField::Icon).unwrap(),
        Some(old_icon.clone())
    );
    f.state
        .handle(Message::Set {
            path: "icon_directory".into(),
            value: json!(null),
        })
        .unwrap();
    assert_eq!(
        initial_path(&f.state.config, f.id, IconField::Icon).unwrap(),
        Some(old_icon)
    );
}

#[test]
fn full_bin_picker_edits_only_the_full_icon_and_merges_concurrent_empty_icon_changes() {
    let mut f = Fixture::new();
    // Also exercises the default used by configurations saved before full-bin icons existed.
    assert!(f.state.config.items[0].icon_full.is_none());
    assert_eq!(f.state.config.items[0].icon_full_index, 0);
    let full = f.file("full.png");
    assert!(apply_selection(&mut f.state, f.id, IconField::IconFull, Some(full.clone())).is_err());
    f.state
        .handle(Message::EditItem {
            id: f.id,
            field: "target".into(),
            value: json!("shell:RecycleBinFolder"),
        })
        .unwrap();
    f.state.flush(true).unwrap();
    f.state.config.items[0].icon_full_index = 12;
    assert!(!apply_selection(&mut f.state, f.id, IconField::IconFull, None).unwrap());
    assert_eq!(f.state.config.items[0].icon_full_index, 12);
    apply_selection(&mut f.state, f.id, IconField::IconFull, Some(full.clone())).unwrap();
    let empty = f.file("empty.ico");
    DockConfig::update(&f.state.path, |config| {
        config.items[0].icon = Some(empty.clone());
        config.items[0].icon_index = 4;
    })
    .unwrap();
    f.state.flush(true).unwrap();
    let saved = DockConfig::load(&f.state.path).unwrap();
    assert_eq!(saved.items[0].icon, Some(empty.clone()));
    assert_eq!(saved.items[0].icon_index, 4);
    assert_eq!(saved.items[0].icon_full, Some(full.clone()));
    assert_eq!(saved.items[0].icon_full_index, 0);
    assert_eq!(
        initial_path(&saved, f.id, IconField::IconFull).unwrap(),
        Some(full)
    );
    f.state
        .handle(Message::EditItem {
            id: f.id,
            field: "icon_full".into(),
            value: json!(""),
        })
        .unwrap();
    assert!(f.state.config.items[0].icon_full.is_none());
    assert_eq!(
        initial_path(&f.state.config, f.id, IconField::IconFull).unwrap(),
        Some(empty)
    );
    f.state.config.icon_directory = Some(f.root.clone());
    for field in [IconField::Icon, IconField::IconFull] {
        assert_eq!(
            initial_path(&f.state.config, f.id, field).unwrap(),
            Some(f.root.clone())
        );
    }
}
