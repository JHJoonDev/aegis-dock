use aegis_compat::{import_settings_from_ini, list_skins, load_skin};
use aegis_core::config::{Edge, ItemKind, Layering};
use std::{
    fs,
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
}

static NEXT: AtomicU64 = AtomicU64::new(0);
struct Scratch(PathBuf);
impl Scratch {
    fn new() -> Self {
        let p = std::env::temp_dir().join(format!(
            "aegis-compat-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&p).unwrap();
        Self(p)
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn imports_unicode_items_settings_and_sparse_order() {
    let c = import_settings_from_ini(fixture("settings.ini")).unwrap();
    assert_eq!(c.edge, Edge::Bottom);
    assert_eq!(c.monitor, 1);
    assert_eq!(c.appearance.icon_size, 52);
    assert_eq!(c.appearance.zoom_size, 110);
    assert_eq!(c.appearance.zoom_duration_ms, 230);
    assert_eq!(c.appearance.opacity, 0.75);
    assert_eq!(c.appearance.edge_offset, 17);
    assert_eq!(c.appearance.centre_offset, 0);
    assert_eq!(c.appearance.centre_offset_percent, 35.0);
    assert_eq!(c.appearance.background_opacity, 0.4);
    assert_eq!(c.appearance.zoom_steps, 230);
    assert!(!c.appearance.zoom_opaque);
    assert_eq!(c.appearance.hover_effect, 3);
    assert_eq!(c.appearance.icon_quality, 1);
    assert_eq!(c.appearance.label_size, 20.0);
    assert_eq!(c.appearance.label_font, "Sample Sans");
    assert!(c.appearance.label.bold && c.appearance.label.italic);
    assert_eq!(c.appearance.label.color, 0xff01_0203);
    assert_eq!(c.appearance.label.outline_color, 0xff00_ff00);
    assert_eq!(c.appearance.label.shadow_color, 0xffff_0000);
    assert_eq!(c.appearance.label.outline_opacity, 0.35);
    assert_eq!(c.appearance.label.shadow_opacity, 0.2);
    assert!(!c.appearance.show_labels);
    assert!(c.behavior.autohide && c.behavior.lock_items && c.behavior.show_running_indicator);
    assert!(!c.behavior.launch_animation);
    assert_eq!(c.appearance.activation_effect, 0);
    assert_eq!(c.behavior.autohide_steps, 180);
    assert_eq!(c.behavior.popup_delay_ms, 270);
    assert!(c.behavior.activate_on_hover && c.behavior.manage_windows);
    assert!(!c.behavior.open_running);
    assert_eq!(c.items[0].open_running, None);
    assert_eq!(c.behavior.hotkey_toggle.as_deref(), Some("Control+Shift+J"));
    assert_eq!(c.behavior.layering, Layering::Normal);
    assert_eq!(c.items.len(), 5);
    assert_eq!(c.items[0].label, "가상 도구");
    assert_eq!(
        c.items[0].icon,
        Some(PathBuf::from(r"C:\가상 폴더\tool.exe"))
    );
    assert_eq!(c.items[0].icon_index, 0);
    assert_eq!(
        c.items[0].kind,
        ItemKind::Shortcut {
            target: r"C:\가상 폴더\tool.exe".into(),
            args: "--query=a=b;keep#hash".into(),
            workdir: r"C:\가상 폴더".into(),
        }
    );
    assert_eq!(c.items[1].kind, ItemKind::Separator);
    assert_eq!(
        c.items.iter().map(|i| i.id).collect::<Vec<_>>(),
        vec![1, 3, 9, 10, 11]
    );
}

#[test]
fn imports_both_recycle_bin_icons() {
    let scratch = Scratch::new();
    let path = scratch.0.join("recycle.ini");
    fs::write(&path, "[Icons]\ncount=1\n0-Command=[RecycleBin]\n0-FileName=Icons\\empty.ico\n0-FileName2=Icons\\full.png\n").unwrap();
    let config = import_settings_from_ini(path).unwrap();
    let item = &config.items[0];
    assert!(item.is_recycle_bin());
    assert_eq!(item.icon, Some(PathBuf::from(r"Icons\empty.ico")));
    assert_eq!(item.icon_index, 0);
    assert_eq!(item.icon_full, Some(PathBuf::from(r"Icons\full.png")));
    assert_eq!(item.icon_full_index, 0);
}

#[test]
fn utf16_le_be_and_utf8_bom_preserve_korean_paths() {
    let scratch = Scratch::new();
    let text = "[RocketDock]\r\nIconMin=50\r\n[Icons]\r\ncount=1\r\n0-Command=C:\\가상\\앱.exe\r\n0-Title=도구\r\n";
    for little in [true, false] {
        let mut bytes = if little {
            vec![0xff, 0xfe]
        } else {
            vec![0xfe, 0xff]
        };
        for c in text.encode_utf16() {
            bytes.extend(if little {
                c.to_le_bytes()
            } else {
                c.to_be_bytes()
            });
        }
        let path = scratch.0.join(format!("{little}.ini"));
        fs::write(&path, bytes).unwrap();
        let c = import_settings_from_ini(&path).unwrap();
        assert_eq!(c.items[0].label, "도구");
        assert_eq!(c.appearance.icon_size, 50);
    }
    let path = scratch.0.join("utf8.ini");
    fs::write(&path, format!("\u{feff}{text}")).unwrap();
    assert_eq!(
        import_settings_from_ini(&path).unwrap().items[0].label,
        "도구"
    );
}

#[test]
fn malformed_numbers_keep_defaults_and_duplicates_use_last() {
    let scratch = Scratch::new();
    let path = scratch.0.join("bad.ini");
    fs::write(&path, "[Settings]\nIconMin=garbage\nIconOpacity=NaN\nZoomWidth=inf\nIconMax=75\nICONMAX=105\n[Icons]\ncount=0\n0-Command=stale.exe\n").unwrap();
    let c = import_settings_from_ini(&path).unwrap();
    assert_eq!(c.appearance.icon_size, 48);
    assert_eq!(c.appearance.opacity, 1.0);
    assert_eq!(c.appearance.zoom_size, 105);
    assert!(c.items.is_empty());
    fs::write(&path, [0xff, 0xfe, 0x30]).unwrap();
    assert!(import_settings_from_ini(path).is_err());
}

#[test]
fn loads_skin_geometry_without_copying_artwork() {
    let path = fixture("SyntheticMist");
    let s = load_skin(&path).unwrap();
    assert_eq!(s.name, "SyntheticMist");
    assert_eq!(s.background, Some(path.join("images/mist.png")));
    assert_eq!(
        (s.slice.left, s.slice.top, s.slice.right, s.slice.bottom),
        (4, 6, 8, 10)
    );
    assert_eq!(
        (
            s.outside.left,
            s.outside.top,
            s.outside.right,
            s.outside.bottom
        ),
        (11, 12, 13, 14)
    );
    assert_eq!((s.separator_slice.top, s.separator_slice.bottom), (2, 3));
    assert!(!s.per_edge);
    assert!(list_skins(fixture(""))
        .iter()
        .any(|s| s.name == "SyntheticMist"));
}

#[test]
fn picker_filter_is_case_insensitive_and_show_hidden_never_deletes_assets() {
    let root = fixture("");
    let hidden = vec!["syntheticmist".to_owned()];
    assert!(aegis_compat::list_skins_filtered(&root, &hidden, false).is_empty());
    assert!(aegis_compat::list_skins_filtered(&root, &hidden, true)
        .iter()
        .any(|s| s.name == "SyntheticMist"));
    assert!(root.join("SyntheticMist/Background.ini").is_file());
    assert_eq!(
        aegis_compat::list_skins_filtered(&root, &[], false),
        list_skins(&root)
    );
}

#[test]
fn tolerates_missing_separator_and_rejects_image_traversal() {
    let scratch = Scratch::new();
    let ini = scratch.0.join("BACKGROUND.INI");
    fs::write(&ini, "[Background]\nImage=own.png\nLeftMargin=-10\n").unwrap();
    let s = load_skin(&scratch.0).unwrap();
    assert!(s.separator.is_none());
    assert_eq!(s.slice.left, 0);
    for image in [
        "../escape.png",
        r"C:\outside.png",
        r"\root.png",
        r"a\..\escape.png",
    ] {
        fs::write(&ini, format!("[Background]\nImage={image}\n")).unwrap();
        assert!(load_skin(&scratch.0).is_err(), "accepted {image}");
    }
    assert!(list_skins(scratch.0.join("absent")).is_empty());
    assert!(import_settings_from_ini(scratch.0.join("absent.ini")).is_err());
}

#[test]
fn invalid_position_and_layering_values_use_conservative_defaults() {
    let scratch = Scratch::new();
    let path = scratch.0.join("unverified.ini");
    for value in ["99", "-1", "garbage", "1.5"] {
        fs::write(
            &path,
            format!("[RocketDock]\nSide={value}\nzOrderMode={value}\n"),
        )
        .unwrap();
        let c = import_settings_from_ini(&path).unwrap();
        assert_eq!(c.edge, Edge::Bottom, "unverified Side={value}");
        assert_eq!(
            c.behavior.layering,
            Layering::Normal,
            "unverified zOrderMode={value}"
        );
    }
    fs::write(&path, "[RocketDock]\n").unwrap();
    assert_eq!(
        import_settings_from_ini(path).unwrap().behavior.layering,
        Layering::Normal
    );
}

#[test]
fn imports_all_confirmed_edge_and_layering_values() {
    let scratch = Scratch::new();
    let path = scratch.0.join("enum.ini");
    for (value, expected) in [
        (0, Edge::Top),
        (1, Edge::Bottom),
        (2, Edge::Left),
        (3, Edge::Right),
    ] {
        fs::write(&path, format!("[RocketDock]\nSide={value}\n")).unwrap();
        assert_eq!(import_settings_from_ini(&path).unwrap().edge, expected);
    }
    for (value, expected) in [
        (0, Layering::AlwaysOnTop),
        (1, Layering::Normal),
        (2, Layering::Desktop),
    ] {
        fs::write(&path, format!("[RocketDock]\nzOrderMode={value}\n")).unwrap();
        assert_eq!(
            import_settings_from_ini(&path).unwrap().behavior.layering,
            expected
        );
    }
}
