//! Native APIs use windows 0.58 HWND types to match the dock host.
mod activation;
mod hooks;
mod running;
mod target;

pub use activation::activate_or_cycle;
pub use hooks::{register_shell_hook, Change, HotkeyRegistration, ShellHookRegistration};
pub use running::{RunningTracker, RunningWindow};
pub use target::{resolve_target, AppIdentity};
