//! Windows app-window tracking, activation and global hotkeys for AegisDock.
#![warn(missing_docs)]
mod identity;
pub use identity::{normalize_path, normalize_windows_path, paths_match};
#[cfg(windows)]
mod native;
#[cfg(windows)]
pub use native::*;
