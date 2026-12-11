use aegis_settings::{Message, SettingsState};
use serde_json::Value;

/// Selecting the built-in procedural background must survive save and reload.
#[test]
fn procedural_skin_selection_persists() {
    let dir = std::env::temp_dir().join(format!("jdock-procedural-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("config.toml");
    std::fs::write(&path, "[appearance]\nskin = \"Example\"\n").unwrap();

    let mut state = SettingsState::load(path.clone()).unwrap();
    state
        .handle(Message::Set {
            path: "appearance.skin".into(),
            value: Value::String("procedural".into()),
        })
        .unwrap();
    assert!(state.flush(true).unwrap());

    let text = std::fs::read_to_string(&path).unwrap();
    let reloaded = aegis_core::config::DockConfig::load(&path).unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(
        reloaded.appearance.skin.as_deref(),
        Some("procedural"),
        "{text}"
    );
}
