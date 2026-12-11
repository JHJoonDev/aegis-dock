#![cfg(windows)]
use aegis_win::{RunningTracker, RunningWindow};
use std::{
    path::PathBuf,
    process::{Child, Command},
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use windows::Win32::{
    Foundation::HWND,
    UI::WindowsAndMessaging::{GetWindowThreadProcessId, IsWindow, PostMessageW, WM_CLOSE},
};

fn notepad(window: &RunningWindow) -> bool {
    window
        .image_path
        .as_deref()
        .and_then(|path| path.file_name())
        .is_some_and(|name| name.eq_ignore_ascii_case("notepad.exe"))
        || window
            .aumid
            .as_deref()
            .is_some_and(|aumid| aumid.contains("WindowsNotepad"))
}

struct Session {
    child: Child,
    owned_windows: Vec<(HWND, u32)>,
    file: PathBuf,
}
impl Drop for Session {
    fn drop(&mut self) {
        for &(hwnd, expected_pid) in &self.owned_windows {
            let mut current_pid = 0;
            if unsafe {
                IsWindow(hwnd).as_bool()
                    && GetWindowThreadProcessId(hwnd, Some(&mut current_pid)) != 0
                    && current_pid == expected_pid
            } {
                unsafe {
                    let _ = PostMessageW(hwnd, WM_CLOSE, None, None);
                }
            }
        }
        // Only this test's directly spawned child can be terminated as a last resort.
        if self.child.try_wait().ok().flatten().is_none() {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
        let _ = std::fs::remove_file(&self.file);
    }
}

#[test]
#[ignore = "interactive: requires an isolated desktop with no Notepad sessions; opens and closes a test document"]
fn launches_detects_and_closes_its_notepad_window() {
    let mut tracker = RunningTracker::new().unwrap();
    assert!(
        !tracker.snapshot().iter().any(notepad),
        "close existing Notepad sessions before running this test"
    );
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let name = format!("jdock-notepad-{stamp}");
    let file = std::env::temp_dir().join(format!("{name}.txt"));
    std::fs::write(&file, "").unwrap();
    let child = Command::new("notepad.exe").arg(&file).spawn().unwrap();
    let mut session = Session {
        child,
        owned_windows: Vec::new(),
        file,
    };
    let started = Instant::now();
    let record = loop {
        tracker.refresh().unwrap();
        if let Some(record) = tracker
            .snapshot()
            .into_iter()
            .find(|record| notepad(record) && record.title.contains(&name))
        {
            break record;
        }
        assert!(
            started.elapsed() < Duration::from_secs(15),
            "test document did not expose an identifiable Notepad window"
        );
        thread::sleep(Duration::from_millis(50));
    };
    session.owned_windows.push((record.hwnd, record.process_id));
    let target = record
        .image_path
        .clone()
        .unwrap_or_else(|| PathBuf::from(format!("aumid:{}", record.aumid.as_deref().unwrap())));
    assert!(tracker.is_running(&target));
    assert!(tracker.windows_for(&target).contains(&record.hwnd));
    unsafe {
        PostMessageW(record.hwnd, WM_CLOSE, None, None).unwrap();
    }
    let started = Instant::now();
    while unsafe { IsWindow(record.hwnd).as_bool() } {
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "Notepad did not close the empty test document"
        );
        thread::sleep(Duration::from_millis(50));
    }
    tracker.refresh().unwrap();
    assert!(!tracker.windows_for(&target).contains(&record.hwnd));
    session.owned_windows.clear();
}
