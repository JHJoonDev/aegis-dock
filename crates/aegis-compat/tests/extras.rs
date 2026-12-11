use aegis_compat::{import_settings_from_ini_with_extras, load_skin_with_extras};
use std::{
    fs,
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
};

static NEXT: AtomicU64 = AtomicU64::new(0);
struct Scratch(PathBuf);
impl Scratch {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "aegis-compat-extras-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn retains_unmodeled_values_and_metadata_of_skipped_items() {
    let scratch = Scratch::new();
    let path = scratch.0.join("settings.ini");
    fs::write(&path, "[RocketDock]\nFontCharSet=129\nOpenRunning=1\nVendorGlow=가상 값\n[Icons]\ncount=2\n0-Command=own.exe\n0-FileName=own.exe?123456\n0-FileName2=own-alternate.png\n0-ShowCmd=2\n1-DockletFile=own-plugin.dll\n1-Command=plugin\n").unwrap();
    let imported = import_settings_from_ini_with_extras(path).unwrap();
    assert_eq!(imported.config.appearance.spacing, 0);
    assert_eq!(imported.config.items.len(), 1);
    assert_eq!(imported.extras.settings["fontcharset"], "129");
    assert_eq!(imported.extras.settings["openrunning"], "1");
    assert_eq!(imported.extras.settings["vendorglow"], "가상 값");
    let item = imported.extras.item(0);
    assert_eq!(item["filename"], "own.exe?123456");
    assert_eq!(item["filename2"], "own-alternate.png");
    assert_eq!(item["showcmd"], "2");
    assert_eq!(imported.extras.item(1)["dockletfile"], "own-plugin.dll");
}

#[test]
fn retains_all_skin_sections_without_inventing_unknown_semantics() {
    let scratch = Scratch::new();
    // All values are synthetic; extra section syntax is not an asserted RocketDock grammar.
    fs::write(scratch.0.join("Background.ini"), "[Background]\nImage=own.png\nLeftMargin=7\nBlendHint=synthetic\n[UnverifiedEdgeLeft]\nImage=own-left.png\nTint=123\n").unwrap();
    fs::write(scratch.0.join("Separator.ini"), "[Separator]\nImage=own-separator.png\nLeftMargin=3\nRightMargin=4\nOutside-TopMargin=8\nSyntheticRule=keep\n").unwrap();
    let imported = load_skin_with_extras(&scratch.0).unwrap();
    assert_eq!(imported.spec.slice.left, 7);
    assert_eq!(imported.spec.separator_slice.left, 3);
    assert_eq!(imported.spec.separator_slice.right, 4);
    assert_eq!(
        imported.extras.background_sections["background"]["blendhint"],
        "synthetic"
    );
    assert_eq!(
        imported.extras.background_sections["unverifiededgeleft"]["image"],
        "own-left.png"
    );
    assert_eq!(
        imported.extras.separator_sections["separator"]["outside-topmargin"],
        "8"
    );
    assert_eq!(
        imported.extras.separator_sections["separator"]["syntheticrule"],
        "keep"
    );
}
