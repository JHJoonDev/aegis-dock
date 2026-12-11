#[cfg(windows)]
fn main() -> windows::core::Result<()> {
    let exe = std::env::args_os()
        .nth(1)
        .expect("usage: inspect <aegis-dock.exe>");
    let mut total = 0;
    let mut faces = 0;
    for font in aegis_fonts::catalog() {
        for suffix in ["", "_bold"] {
            if !suffix.is_empty() && !font.has_bold {
                continue;
            }
            let bytes = aegis_fonts::load_bytes_from_module(
                std::path::Path::new(&exe),
                &format!("{}{suffix}", font.id),
            )?;
            assert_eq!(&bytes[..4], &[0, 1, 0, 0]);
            total += bytes.len();
            faces += 1;
        }
    }
    println!("font_faces={faces} total_bytes={total}");
    Ok(())
}
#[cfg(not(windows))]
fn main() {
    eprintln!("Resource inspection requires Windows.");
}
