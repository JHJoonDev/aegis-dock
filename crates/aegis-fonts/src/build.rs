//! Build-script helpers. Font bytes are embedded only in the executable consuming this RC.
use std::path::{Path, PathBuf};

/// Generate a Windows RC fragment with named regular/bold RCDATA resources.
/// Append its contents to the app's existing winresource script before compile().
/// This helper reads the assets at build time; this crate never include_bytes!s TTFs.
pub fn write_rc(out_dir: impl AsRef<Path>) -> PathBuf {
    let assets = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../assets/fonts");
    let mut rc = String::from("#pragma code_page(65001)\nLANGUAGE 0,0\n");
    for font in crate::catalog() {
        for (suffix, name) in [("", "Regular.ttf"), ("_bold", "Bold.ttf")] {
            if !suffix.is_empty() && !font.has_bold {
                continue;
            }
            let path = assets
                .join(font.id)
                .join(name)
                .canonicalize()
                .expect("embedded font subset must exist");
            println!("cargo:rerun-if-changed={}", path.display());
            let path = path
                .to_string_lossy()
                .strip_prefix("\\\\?\\")
                .unwrap_or(&path.to_string_lossy())
                .replace('\\', "\\\\")
                .replace('"', "\\\"");
            // RC treats undefined identifiers as resource names. Unquoted
            // uppercase identifiers avoid literal quote bytes in PE names.
            let name = format!("{}{suffix}", font.id).to_ascii_uppercase();
            rc.push_str(&format!("{name} RCDATA \"{path}\"\n"));
        }
    }
    std::fs::create_dir_all(out_dir.as_ref()).expect("create font RC output directory");
    let path = out_dir.as_ref().join("aegis-fonts.rc");
    std::fs::write(&path, rc).expect("write font resource script");
    path
}
