//! CLI subcommands for `aegis-dock.exe` (`audit`, `git-guard`, `gc`).

use aegis_core::config::DockConfig;
use std::ffi::OsString;
use std::io::Read;
use std::path::PathBuf;

/// Dispatch a firewall CLI subcommand if the first argument matches; returns `Some(exit_code)`.
pub fn try_run(args: &[OsString]) -> Option<i32> {
    let first = args.first()?.to_str()?;
    if !matches!(first, "audit" | "git-guard" | "gc") {
        return None;
    }
    #[cfg(windows)]
    unsafe {
        use windows::Win32::System::Console::{AttachConsole, ATTACH_PARENT_PROCESS};
        let _ = AttachConsole(ATTACH_PARENT_PROCESS);
    }
    let code = match first {
        "audit" => run_audit(&args[1..]),
        "git-guard" => run_git_guard(&args[1..]),
        "gc" => run_gc(&args[1..]),
        _ => unreachable!(),
    };
    Some(code)
}

fn run_audit(args: &[OsString]) -> i32 {
    let mut json = false;
    for arg in args {
        match arg.to_str() {
            Some("--json") => json = true,
            Some("--help") | Some("-h") => {
                println!("aegis-dock audit [--json]");
                return 0;
            }
            _ => {
                eprintln!("aegis-dock audit: unknown argument");
                return 2;
            }
        }
    }
    let report = aegis_audit::audit_default();
    if json {
        match serde_json::to_string_pretty(&report) {
            Ok(out) => println!("{out}"),
            Err(err) => {
                eprintln!("aegis-dock audit: {err}");
                return 2;
            }
        }
        return 0;
    }
    println!(
        "AegisDock Audit: high={} medium={} info={} ok={} (guard_blocks_7d={})",
        report.high_count,
        report.medium_count,
        report.info_count,
        report.ok_count,
        report.recent_guard_blocks_7d
    );
    for finding in &report.findings {
        println!(
            "[{:?}] {} | {} | {} | {}",
            finding.level, finding.agent, finding.item, finding.value, finding.where_path
        );
    }
    0
}

fn run_git_guard(args: &[OsString]) -> i32 {
    let mut repo = PathBuf::from(".");
    let mut hook = false;
    let mut range: Option<String> = None;
    let mut json = false;
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        match arg.to_str() {
            Some("--repo") => {
                let Some(val) = iter.next() else {
                    eprintln!("[aegis-gitguard] BLOCK: --repo requires a path");
                    return 2;
                };
                repo = PathBuf::from(val);
            }
            Some("--hook") => hook = true,
            Some("--range") => {
                let Some(val) = iter.next() else {
                    eprintln!("[aegis-gitguard] BLOCK: --range requires a commit range");
                    return 2;
                };
                range = Some(val.to_string_lossy().into_owned());
            }
            Some("--json") => json = true,
            Some("--help") | Some("-h") => {
                println!("aegis-dock git-guard [--repo PATH] (--hook | --range RANGE) [--json]");
                return 0;
            }
            _ => {
                // Git passes `<remote> <url>` positionally to pre-push hooks; ignore when --hook is set.
                if !hook {
                    eprintln!("[aegis-gitguard] BLOCK: unknown argument");
                    return 2;
                }
            }
        }
    }
    let result = if hook {
        let mut stdin_text = String::new();
        if let Err(err) = std::io::stdin().read_to_string(&mut stdin_text) {
            eprintln!("[aegis-gitguard] BLOCK: read stdin failed ({err})");
            return 2;
        }
        aegis_gitguard::run_pre_push_hook(&repo, &stdin_text)
    } else if let Some(spec) = range {
        aegis_gitguard::scan_range(&repo, &spec)
    } else {
        eprintln!("[aegis-gitguard] BLOCK: specify --hook or --range");
        return 2;
    };

    match result {
        Ok(report) => {
            if json {
                if let Ok(out) = serde_json::to_string_pretty(&report) {
                    println!("{out}");
                }
            } else {
                for f in &report.findings {
                    eprintln!(
                        "[aegis-gitguard] BLOCK {} {}: {}",
                        f.commit, f.location, f.categories
                    );
                }
                eprintln!(
                    "[aegis-gitguard] checked {} commit(s); {} finding group(s)",
                    report.checked_commits,
                    report.findings.len()
                );
            }
            if report.is_clean() {
                0
            } else {
                1
            }
        }
        Err(err) => {
            eprintln!("[aegis-gitguard] BLOCK: {err}");
            2
        }
    }
}

fn run_gc(args: &[OsString]) -> i32 {
    let mut apply = false;
    let mut stage2 = false;
    let mut json = false;
    let mut min_age = 60u64;
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        match arg.to_str() {
            Some("--dry-run") => apply = false,
            Some("--apply") => apply = true,
            Some("--stage2") => stage2 = true,
            Some("--json") => json = true,
            Some("--min-age-minutes") => {
                let Some(val) = iter.next().and_then(|v| v.to_str()).and_then(|s| s.parse().ok())
                else {
                    eprintln!("aegis-dock gc: invalid --min-age-minutes");
                    return 2;
                };
                min_age = val;
            }
            Some("--help") | Some("-h") => {
                println!("aegis-dock gc [--dry-run | --apply] [--stage2] [--min-age-minutes N] [--json]");
                return 0;
            }
            _ => {
                eprintln!("aegis-dock gc: unknown argument");
                return 2;
            }
        }
    }

    let cfg = DockConfig::load(&DockConfig::default_path()).unwrap_or_default();
    let opts = aegis_gc::GcOptions::default_for_current_user(
        cfg.firewall.watched_repos,
        stage2 || cfg.firewall.gc_stage2_enabled,
        min_age,
        cfg.firewall.gc_use_recycle_bin,
    );

    if apply {
        let res = aegis_gc::apply_gc(&opts);
        if json {
            if let Ok(out) = serde_json::to_string_pretty(&res) {
                println!("{out}");
            }
        } else {
            println!(
                "AegisDock GC ({}): reclaimed {} item(s), {} bytes (recycle_bin={}, busy={})",
                res.status,
                res.reclaimed_items,
                res.reclaimed_bytes,
                res.used_recycle_bin,
                res.busy.is_busy
            );
        }
        0
    } else {
        let plan = aegis_gc::plan_gc(&opts);
        if json {
            if let Ok(out) = serde_json::to_string_pretty(&plan) {
                println!("{out}");
            }
        } else {
            println!(
                "AegisDock GC Dry-Run: candidates={} stage1={} bytes stage2={} bytes busy={} protected_skips={}",
                plan.candidates.len(),
                plan.stage1_bytes,
                plan.stage2_bytes,
                plan.busy.is_busy,
                plan.protected_skips
            );
        }
        0
    }
}
