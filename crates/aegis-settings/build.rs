fn main() {
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    let icon = std::path::PathBuf::from(std::env::var_os("CARGO_MANIFEST_DIR").unwrap())
        .join("../../assets/brand/aegis-dock.ico");
    println!("cargo:rerun-if-changed={}", icon.display());
    winresource::WindowsResource::new()
        .set_icon_with_id(icon.to_str().expect("brand icon path must be UTF-8"), "1")
        .set("ProductName", "AegisDock")
        .set("FileDescription", "AegisDock Settings & Firewall Console")
        .set("LegalCopyright", "AegisDock contributors")
        .compile()
        .expect("embed original AegisDock branding");
}
