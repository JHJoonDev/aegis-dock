#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]
#[cfg(windows)]
mod icon_picker;
#[cfg(windows)]
mod native;
#[cfg(windows)]
mod windows_host;
#[cfg(windows)]
fn main() {
    if let Err(error) = windows_host::run() {
        eprintln!("AegisDock 설정: {error}");
        std::process::exit(1);
    }
}
#[cfg(not(windows))]
fn main() {
    eprintln!("Windows 11 and WebView2 required.");
    std::process::exit(1);
}
