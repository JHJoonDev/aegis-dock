fn main() {
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    let root = std::path::PathBuf::from(std::env::var_os("CARGO_MANIFEST_DIR").unwrap())
        .join("../../assets/brand");
    let mut resources = winresource::WindowsResource::new();
    for (id, name) in [
        ("1", "aegis-dock.ico"),
        ("2", "tray-light.ico"),
        ("3", "tray-dark.ico"),
    ] {
        let path = root.join(name);
        println!("cargo:rerun-if-changed={}", path.display());
        resources.set_icon_with_id(path.to_str().unwrap(), id);
    }
    resources
        .set("ProductName", "AegisDock")
        .set(
            "FileDescription",
            "AegisDock - AI Coding Agent Firewall & Desktop Dock",
        )
        .set("LegalCopyright", "AegisDock contributors");
    let font_rc = aegis_fonts::build::write_rc(std::env::var_os("OUT_DIR").unwrap());
    resources
        .append_rc_content(&std::fs::read_to_string(font_rc).expect("read bundled font resources"));
    resources.compile().expect("embed original AegisDock icons");
}
