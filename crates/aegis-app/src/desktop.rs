use aegis_core::{
    config::{DockConfig, DockItem, ItemKind},
    hotkey::Hotkey,
};
use aegis_win::{HotkeyRegistration, RunningTracker, ShellHookRegistration};
use std::{
    collections::{HashMap, HashSet},
    path::PathBuf,
};
use windows::{
    core::Result,
    Win32::Foundation::{HWND, LPARAM, WPARAM},
};

const HOTKEY_ID: i32 = 0x4a44;

pub struct Status {
    pub tracker: bool,
    pub shell_hook: bool,
    pub hotkey: bool,
    pub windows: usize,
}

#[derive(Default)]
pub struct Desktop {
    tracker: Option<RunningTracker>,
    hook: Option<ShellHookRegistration>,
    hotkey: Option<HotkeyRegistration>,
    hotkey_spec: Option<String>,
    targets: HashMap<u64, PathBuf>,
    running: HashSet<u64>,
    window: HWND,
    hotkey_attempt: Option<std::time::Instant>,
    hotkey_error: Option<String>,
    hotkey_invalid: bool,
    synthetic: bool,
}
impl Desktop {
    pub fn status(&self) -> Status {
        Status {
            tracker: self.tracker.is_some(),
            shell_hook: self.hook.is_some(),
            hotkey: self.hotkey.is_some(),
            windows: self
                .tracker
                .as_ref()
                .map(|t| t.snapshot().len())
                .unwrap_or(0),
        }
    }
    pub fn sync(&mut self, hwnd: HWND, config: &DockConfig) {
        if self.synthetic {
            return;
        }
        if !hwnd.0.is_null() {
            self.window = hwnd;
            if self.hotkey_spec != config.behavior.hotkey_toggle {
                self.hotkey = None;
                self.hotkey_spec = config.behavior.hotkey_toggle.clone();
                self.hotkey_attempt = None;
                self.hotkey_error = None;
                self.hotkey_invalid = false;
            }
        }
        let needed = config.behavior.show_running_indicator
            || config.behavior.open_running
            || config
                .items
                .iter()
                .any(|item| item.open_running == Some(true));
        self.targets = config
            .items
            .iter()
            .filter_map(|item| identity_target(item).map(|target| (item.id, target)))
            .collect();
        if needed && self.tracker.is_none() {
            match RunningTracker::new() {
                Ok(tracker) => self.tracker = Some(tracker),
                Err(error) => eprintln!("running tracker: {error}"),
            }
        }
        if !needed {
            self.tracker = None;
            self.hook = None;
        }
        self.refresh();
        if hwnd.0.is_null() {
            return;
        } // Offscreen capture never registers hooks or hotkeys.
        if self.tracker.is_some() && self.hook.is_none() {
            match aegis_win::register_shell_hook(hwnd) {
                Ok(hook) => self.hook = Some(hook),
                Err(error) => eprintln!("shell notifications: {error}"),
            }
        }
    }
    pub fn refresh(&mut self) -> bool {
        if self.synthetic {
            return false;
        }
        if let Some(tracker) = &mut self.tracker {
            if let Err(error) = tracker.refresh() {
                eprintln!("refresh running windows: {error}");
            }
        }
        self.retry_hotkey();
        self.recompute()
    }
    fn retry_hotkey(&mut self) {
        if self.window.0.is_null()
            || self.hotkey.is_some()
            || self.hotkey_invalid
            || self
                .hotkey_attempt
                .is_some_and(|time| time.elapsed().as_secs() < 5)
        {
            return;
        }
        let Some(spec) = self
            .hotkey_spec
            .as_deref()
            .filter(|spec| !spec.trim().is_empty())
        else {
            return;
        };
        self.hotkey_attempt = Some(std::time::Instant::now());
        let result = match Hotkey::parse(spec) {
            Ok(parsed) => {
                HotkeyRegistration::new(self.window, HOTKEY_ID, parsed).map_err(|e| e.to_string())
            }
            Err(error) => {
                self.hotkey_invalid = true;
                Err(error.to_string())
            }
        };
        match result {
            Ok(guard) => {
                self.hotkey = Some(guard);
                self.hotkey_error = None;
            }
            Err(error) => {
                if self.hotkey_error.as_ref() != Some(&error) {
                    eprintln!("hotkey {spec}: {error}");
                }
                self.hotkey_error = Some(error);
            }
        }
    }
    fn recompute(&mut self) -> bool {
        let running = self
            .targets
            .iter()
            .filter(|(_, target)| {
                self.tracker
                    .as_ref()
                    .is_some_and(|tracker| tracker.is_running(target))
            })
            .map(|(id, _)| *id)
            .collect();
        let changed = self.running != running;
        self.running = running;
        changed
    }
    pub fn is_running(&self, id: u64) -> bool {
        self.running.contains(&id)
    }
    pub fn shell_message(&mut self, msg: u32, wp: WPARAM, lp: LPARAM) -> Option<bool> {
        if !self
            .hook
            .as_ref()
            .is_some_and(|hook| hook.message_id == msg)
        {
            return None;
        }
        let changed = self
            .tracker
            .as_mut()
            .is_some_and(|tracker| tracker.handle_shell_message(wp, lp).is_some());
        Some(changed && self.recompute())
    }
    pub fn matches_hotkey(&self, wp: WPARAM) -> bool {
        self.hotkey
            .as_ref()
            .is_some_and(|key| key.id() as usize == wp.0)
    }
    pub fn activate_existing(&mut self, item: &DockItem, global: bool) -> Result<bool> {
        if !item.open_running.unwrap_or(global) {
            return Ok(false);
        }
        activate_found(&self.matched_windows(item)?, aegis_win::activate_or_cycle)
    }
    /// Snapshot eligible windows using the same executable/AUMID identity as running indicators.
    /// Does not activate anything and intentionally ignores reuse policy for explicit previews.
    pub fn matched_windows(&mut self, item: &DockItem) -> Result<Vec<HWND>> {
        if self.synthetic {
            return Err(windows::core::Error::new(
                windows::Win32::Foundation::E_ACCESSDENIED,
                "synthetic running state is capture-only",
            ));
        }
        let Some(target) = identity_target(item) else {
            return Ok(Vec::new());
        };
        if self.tracker.is_none() {
            self.tracker = Some(RunningTracker::new()?);
        }
        let tracker = self.tracker.as_mut().unwrap();
        tracker.refresh()?;
        // windows_for revalidates HWND, visibility and original process ID, not just path.
        Ok(tracker.windows_for(&target))
    }
    pub fn detach(&mut self) {
        self.hotkey = None;
        self.hook = None;
        self.hotkey_spec = None;
        self.window = HWND::default();
        self.hotkey_attempt = None;
        self.hotkey_error = None;
    }
    pub fn simulate_running(&mut self, ids: HashSet<u64>) {
        self.detach();
        self.tracker = None;
        self.targets.clear();
        self.running = ids;
        self.synthetic = true;
    }
}

fn activate_found<F>(windows: &[HWND], activate: F) -> Result<bool>
where
    F: FnOnce(&[HWND]) -> Result<Option<HWND>>,
{
    if windows.is_empty() {
        return Ok(false);
    }
    // In particular, foreground-denied errors propagate: the caller must not launch a duplicate.
    activate(windows).map(|window| window.is_some())
}

fn identity_target(item: &DockItem) -> Option<PathBuf> {
    let ItemKind::Shortcut {
        target,
        args,
        workdir,
    } = &item.kind
    else {
        return None;
    };
    if target.starts_with('[') {
        return None;
    }
    let arguments = args.trim().trim_matches('"');
    let lower = arguments.to_ascii_lowercase();
    if lower.starts_with("shell:appsfolder\\") || lower.starts_with("aumid:") {
        return Some(arguments.split_whitespace().next()?.into());
    }
    let target = target.trim().trim_matches('"');
    let path = PathBuf::from(target);
    if !path.is_absolute() && !target.contains([':', '%', '\\', '/']) {
        if let Some(found) = std::env::var_os("PATH").and_then(|paths| {
            std::env::split_paths(&paths)
                .map(|root| root.join(&path))
                .find(|path| path.is_file())
        }) {
            return Some(found);
        }
    }
    if !path.is_absolute() && !workdir.is_empty() && !target.contains(':') {
        return Some(PathBuf::from(workdir).join(path));
    }
    Some(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn appsfolder_arguments_match_the_package_instead_of_explorer() {
        let item = DockItem {
            kind: ItemKind::Shortcut {
                target: "explorer.exe".into(),
                args: "shell:AppsFolder\\Synthetic.App!Main".into(),
                workdir: String::new(),
            },
            ..Default::default()
        };
        assert_eq!(
            identity_target(&item),
            Some(PathBuf::from("shell:AppsFolder\\Synthetic.App!Main"))
        );
    }
    #[test]
    fn foreground_denial_is_not_a_launch_fallback() {
        let fake = HWND(std::ptr::dangling_mut::<std::ffi::c_void>());
        let result = activate_found(&[fake], |_| {
            Err(windows::core::Error::new(
                windows::Win32::Foundation::E_ACCESSDENIED,
                "denied",
            ))
        });
        assert!(result.is_err());
        assert!(!activate_found(&[], |_| panic!("empty lists must not activate")).unwrap());
        assert!(!activate_found(&[fake], |_| Ok(None)).unwrap());
    }
    #[test]
    fn per_item_never_overrides_global_reuse_without_querying_windows() {
        let mut desktop = Desktop::default();
        let item = DockItem {
            open_running: Some(false),
            ..Default::default()
        };
        assert!(!desktop.activate_existing(&item, true).unwrap());
        assert!(desktop.tracker.is_none());
    }
    #[test]
    fn explicit_preview_never_uses_capture_only_running_state() {
        let mut desktop = Desktop::default();
        desktop.simulate_running(HashSet::from([1]));
        assert!(desktop.matched_windows(&DockItem::default()).is_err());
        assert!(desktop.tracker.is_none());
    }
    #[test]
    fn preview_of_non_window_target_does_not_start_tracker() {
        let mut desktop = Desktop::default();
        let item = DockItem {
            kind: ItemKind::Separator,
            ..Default::default()
        };
        assert!(desktop.matched_windows(&item).unwrap().is_empty());
        assert!(desktop.tracker.is_none());
    }
}
