#[cfg(windows)]
fn main() -> windows::core::Result<()> {
    let tracker = aegis_win::RunningTracker::new()?;
    let records = tracker.snapshot();
    println!(
        "visible_app_windows={} with_image_path={} with_aumid={}",
        records.len(),
        records
            .iter()
            .filter(|record| record.image_path.is_some())
            .count(),
        records
            .iter()
            .filter(|record| record.aumid.is_some())
            .count()
    );
    if let Some(target) = std::env::args_os().nth(1) {
        println!(
            "matching_windows={}",
            tracker.windows_for(std::path::Path::new(&target)).len()
        );
    }
    Ok(())
}

#[cfg(not(windows))]
fn main() {
    eprintln!("Window snapshots require Windows.");
}
