//! CLI subcommands for `aegis-dock.exe` (`audit`, `git-guard`, `gc`, `mcp-guard`, `ledger`, `rewind`, `mcp-proxy`, `timemachine`, `portwatch`).

use aegis_core::config::DockConfig;
use std::collections::BTreeSet;
use std::ffi::OsString;
use std::io::Read;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

/// Dispatch a firewall CLI subcommand if the first argument matches; returns `Some(exit_code)`.
pub fn try_run(args: &[OsString]) -> Option<i32> {
    let first = args.first()?.to_str()?;
    if !matches!(
        first,
        "audit"
            | "git-guard"
            | "gc"
            | "mcp-guard"
            | "ledger"
            | "rewind"
            | "mcp-proxy"
            | "timemachine"
            | "portwatch"
    ) {
        return None;
    }
    #[cfg(windows)]
    if first != "mcp-proxy" {
        unsafe {
            use windows::Win32::System::Console::{AttachConsole, ATTACH_PARENT_PROCESS};
            let _ = AttachConsole(ATTACH_PARENT_PROCESS);
        }
    }
    let code = match first {
        "audit" => run_audit(&args[1..]),
        "git-guard" => run_git_guard(&args[1..]),
        "gc" => run_gc(&args[1..]),
        "mcp-guard" => run_mcp_guard(&args[1..]),
        "ledger" => run_ledger(&args[1..]),
        "rewind" => run_rewind(&args[1..]),
        "mcp-proxy" => run_mcp_proxy(&args[1..]),
        "timemachine" => run_timemachine(&args[1..]),
        "portwatch" => run_portwatch(&args[1..]),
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
                if hook {
                    let repo_name = repo
                        .canonicalize()
                        .ok()
                        .and_then(|p| p.file_name().and_then(|n| n.to_str()).map(str::to_owned))
                        .or_else(|| {
                            repo.file_name()
                                .and_then(|n| n.to_str())
                                .filter(|n| !n.is_empty() && *n != ".")
                                .map(str::to_owned)
                        })
                        .unwrap_or_else(|| "repo".into());
                    let categories: Vec<String> = report
                        .findings
                        .iter()
                        .flat_map(|f| f.categories.split(','))
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned)
                        .collect::<BTreeSet<_>>()
                        .into_iter()
                        .collect();
                    let timestamp_secs = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .map(|d| d.as_secs())
                        .unwrap_or(0);
                    let event = aegis_gitguard::LastBlockEvent {
                        timestamp_secs,
                        repo_name,
                        finding_count: report.findings.len(),
                        categories,
                    };
                    let _ = aegis_gitguard::record_last_block(
                        &aegis_gitguard::default_last_block_path(),
                        &event,
                    );
                }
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

fn run_mcp_guard(args: &[OsString]) -> i32 {
    let mut json = false;
    let mut workspace: Option<PathBuf> = None;
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        match arg.to_str() {
            Some("--json") => json = true,
            Some("--workspace") => {
                let Some(val) = iter.next() else {
                    eprintln!("aegis-dock mcp-guard: --workspace requires a path");
                    return 2;
                };
                workspace = Some(PathBuf::from(val));
            }
            Some("--help") | Some("-h") => {
                println!("aegis-dock mcp-guard [--json] [--workspace PATH]");
                return 0;
            }
            _ => {
                eprintln!("aegis-dock mcp-guard: unknown argument");
                return 2;
            }
        }
    }
    let report = aegis_mcp_guard::scan_default(workspace.as_deref());
    if json {
        match serde_json::to_string_pretty(&report) {
            Ok(out) => println!("{out}"),
            Err(err) => {
                eprintln!("aegis-dock mcp-guard: {err}");
                return 2;
            }
        }
        return 0;
    }
    println!(
        "AegisDock MCP Guard: mcp_files={} skill_files={} high={} medium={} info={}",
        report.scanned_mcp_files,
        report.scanned_skill_files,
        report.high_count,
        report.medium_count,
        report.info_count
    );
    for finding in &report.findings {
        println!(
            "[{:?}] {} | {} | {} | {} | {}",
            finding.severity,
            finding.rule_id,
            finding.agent,
            finding.target,
            finding.where_path,
            finding.detail
        );
    }
    0
}

fn run_ledger(args: &[OsString]) -> i32 {
    let mut days = 30u32;
    let mut json = false;
    let mut roots: Vec<PathBuf> = Vec::new();
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        match arg.to_str() {
            Some("--days") => {
                let Some(val) = iter
                    .next()
                    .and_then(|v| v.to_str())
                    .and_then(|s| s.parse::<u32>().ok())
                else {
                    eprintln!("aegis-dock ledger: invalid --days value");
                    return 2;
                };
                days = val.clamp(1, 365);
            }
            Some("--json") => json = true,
            Some("--roots") => {
                let Some(val) = iter.next() else {
                    eprintln!("aegis-dock ledger: --roots requires a directory path");
                    return 2;
                };
                roots.push(PathBuf::from(val));
            }
            Some("--help") | Some("-h") => {
                println!("aegis-dock ledger [--days N] [--json] [--roots DIR]");
                return 0;
            }
            _ => {
                eprintln!("aegis-dock ledger: unknown argument");
                return 2;
            }
        }
    }
    let report = aegis_ledger::analyze_default(days, &roots);
    if json {
        match serde_json::to_string_pretty(&report) {
            Ok(out) => println!("{out}"),
            Err(err) => {
                eprintln!("aegis-dock ledger: {err}");
                return 2;
            }
        }
        return 0;
    }
    println!(
        "AegisDock Ledger ({}d): agents={} sessions={} turns={} tokens={}{} active_min={} thrash_alerts={}",
        report.days,
        report.by_agent.len(),
        report.total_sessions,
        report.total_turns,
        report.total_tokens,
        if report.has_estimated { " (incl. est.)" } else { "" },
        report.active_minutes,
        report.thrash_count
    );
    for ag in &report.by_agent {
        println!(
            "  {} | sessions={} turns={} tokens={}{} thrash={}",
            ag.agent,
            ag.sessions,
            ag.turns,
            ag.total_tokens,
            if ag.estimated { " (est.)" } else { " (exact)" },
            ag.thrash_count
        );
    }
    for alert in &report.thrash_alerts {
        println!(
            "  [THRASH] {} | {} | {}",
            alert.agent, alert.target, alert.summary
        );
    }
    0
}

fn run_rewind(args: &[OsString]) -> i32 {
    let Some(sub) = args.first().and_then(|s| s.to_str()) else {
        eprintln!("aegis-dock rewind: specify subcommand (save | list | diff | restore)");
        return 2;
    };
    if matches!(sub, "--help" | "-h") {
        println!("aegis-dock rewind <save|list|diff|restore> [--workspace DIR] [--label TEXT] [--id SNAP_ID] [--dry-run] [--store DIR] [--json]");
        return 0;
    }

    let mut workspace = PathBuf::from(".");
    let mut store: Option<PathBuf> = None;
    let mut label = String::from("manual");
    let mut snap_id: Option<String> = None;
    let mut dry_run = false;
    let mut json = false;

    let mut iter = args[1..].iter();
    while let Some(arg) = iter.next() {
        match arg.to_str() {
            Some("--workspace") => {
                let Some(v) = iter.next() else {
                    eprintln!("aegis-dock rewind: --workspace requires a path");
                    return 2;
                };
                workspace = PathBuf::from(v);
            }
            Some("--store") => {
                let Some(v) = iter.next() else {
                    eprintln!("aegis-dock rewind: --store requires a path");
                    return 2;
                };
                store = Some(PathBuf::from(v));
            }
            Some("--label") => {
                let Some(v) = iter.next() else {
                    eprintln!("aegis-dock rewind: --label requires a value");
                    return 2;
                };
                label = v.to_string_lossy().into_owned();
            }
            Some("--id") => {
                let Some(v) = iter.next() else {
                    eprintln!("aegis-dock rewind: --id requires a snapshot ID");
                    return 2;
                };
                snap_id = Some(v.to_string_lossy().into_owned());
            }
            Some("--dry-run") => dry_run = true,
            Some("--json") => json = true,
            Some("--help") | Some("-h") => {
                println!("aegis-dock rewind <save|list|diff|restore> [--workspace DIR] [--label TEXT] [--id SNAP_ID] [--dry-run] [--store DIR] [--json]");
                return 0;
            }
            _ => {
                eprintln!("aegis-dock rewind: unknown argument");
                return 2;
            }
        }
    }

    let store_dir = store.unwrap_or_else(|| aegis_rewind::default_store_dir(&workspace));
    match sub {
        "save" => match aegis_rewind::save_snapshot(&workspace, &store_dir, &label) {
            Ok(summary) => {
                if json {
                    if let Ok(out) = serde_json::to_string_pretty(&summary) {
                        println!("{out}");
                    }
                } else {
                    println!(
                        "AegisDock Rewind Saved: {} | files={} bytes={} skipped_denylist={} skipped_oversized={} label={}",
                        summary.id,
                        summary.file_count,
                        summary.total_bytes,
                        summary.skipped_denylist,
                        summary.skipped_oversized,
                        summary.label
                    );
                }
                0
            }
            Err(err) => {
                eprintln!("aegis-dock rewind save: {err}");
                2
            }
        },
        "list" => match aegis_rewind::list_snapshots(&workspace, &store_dir) {
            Ok(items) => {
                if json {
                    if let Ok(out) = serde_json::to_string_pretty(&items) {
                        println!("{out}");
                    }
                } else {
                    println!("AegisDock Rewind Snapshots ({}):", items.len());
                    for s in &items {
                        println!(
                            "  {} | files={} bytes={} pre_restore={} | {}",
                            s.id, s.file_count, s.total_bytes, s.pre_restore, s.label
                        );
                    }
                }
                0
            }
            Err(err) => {
                eprintln!("aegis-dock rewind list: {err}");
                2
            }
        },
        "diff" => {
            let Some(id) = snap_id else {
                eprintln!("aegis-dock rewind diff: --id is required");
                return 2;
            };
            match aegis_rewind::diff_snapshot(&workspace, &store_dir, &id) {
                Ok(diff) => {
                    if json {
                        if let Ok(out) = serde_json::to_string_pretty(&diff) {
                            println!("{out}");
                        }
                    } else {
                        println!(
                            "AegisDock Rewind Diff ({}): added={} modified={} deleted={}",
                            diff.snapshot_id,
                            diff.added.len(),
                            diff.modified.len(),
                            diff.deleted.len()
                        );
                        for p in &diff.added {
                            println!("  + {p}");
                        }
                        for p in &diff.modified {
                            println!("  ~ {p}");
                        }
                        for p in &diff.deleted {
                            println!("  - {p}");
                        }
                    }
                    0
                }
                Err(err) => {
                    eprintln!("aegis-dock rewind diff: {err}");
                    2
                }
            }
        }
        "restore" => {
            let Some(id) = snap_id else {
                eprintln!("aegis-dock rewind restore: --id is required");
                return 2;
            };
            match aegis_rewind::restore_snapshot(&workspace, &store_dir, &id, dry_run) {
                Ok(report) => {
                    if json {
                        if let Ok(out) = serde_json::to_string_pretty(&report) {
                            println!("{out}");
                        }
                    } else {
                        println!(
                            "AegisDock Rewind Restore ({}, dry_run={}): restored={} removed={} unchanged={} skipped_reparse={}",
                            report.snapshot_id,
                            report.dry_run,
                            report.restored_files,
                            report.removed_files,
                            report.unchanged_files,
                            report.skipped_reparse
                        );
                        if let Some(pre) = &report.pre_restore_snapshot {
                            println!("  pre-restore safety snapshot: {}", pre.id);
                        }
                    }
                    0
                }
                Err(err) => {
                    eprintln!("aegis-dock rewind restore: {err}");
                    2
                }
            }
        }
        _ => {
            eprintln!("aegis-dock rewind: unknown subcommand '{sub}'");
            2
        }
    }
}

fn run_mcp_proxy(args: &[OsString]) -> i32 {
    let mut target: Option<String> = None;
    let mut target_args: Vec<String> = Vec::new();
    let mut audit_log: Option<PathBuf> = None;
    let mut allowed_pkgs: Vec<String> = Vec::new();

    let mut i = 0usize;
    while i < args.len() {
        match args[i].to_str() {
            Some("--target") => {
                i += 1;
                let Some(val) = args.get(i) else {
                    eprintln!("aegis-dock mcp-proxy: --target requires a command");
                    return 2;
                };
                target = Some(val.to_string_lossy().into_owned());
            }
            Some("--audit-log") => {
                i += 1;
                let Some(val) = args.get(i) else {
                    eprintln!("aegis-dock mcp-proxy: --audit-log requires a path");
                    return 2;
                };
                audit_log = Some(PathBuf::from(val));
            }
            Some("--allow-pkg") => {
                i += 1;
                let Some(val) = args.get(i) else {
                    eprintln!("aegis-dock mcp-proxy: --allow-pkg requires a package name");
                    return 2;
                };
                allowed_pkgs.push(val.to_string_lossy().into_owned());
            }
            Some("--") => {
                for rest in &args[i + 1..] {
                    target_args.push(rest.to_string_lossy().into_owned());
                }
                break;
            }
            Some("--help") | Some("-h") => {
                println!("aegis-dock mcp-proxy --target CMD [--audit-log PATH] [--allow-pkg PKG] [-- ARGS...]");
                return 0;
            }
            _ => {
                eprintln!("aegis-dock mcp-proxy: unknown argument");
                return 2;
            }
        }
        i += 1;
    }

    let Some(cmd) = target else {
        eprintln!("aegis-dock mcp-proxy: --target is required");
        return 2;
    };
    let config = aegis_proxy::ProxyConfig {
        audit_log,
        allowed_ephemeral_packages: allowed_pkgs,
        ..aegis_proxy::ProxyConfig::default()
    };
    match aegis_proxy::run_stdio_proxy(&cmd, &target_args, config) {
        Ok(code) => code,
        Err(err) => {
            eprintln!("aegis-dock mcp-proxy: {err}");
            2
        }
    }
}

fn run_timemachine(args: &[OsString]) -> i32 {
    let Some(sub) = args.first().and_then(|s| s.to_str()) else {
        eprintln!("aegis-dock timemachine: specify subcommand (snapshot | list | diff | restore)");
        return 2;
    };
    if matches!(sub, "--help" | "-h") {
        println!("aegis-dock timemachine <snapshot|list|diff|restore> [--workspace DIR] [--label TEXT] [--id SNAP_ID] [--path REL]... [--dry-run] [--store DIR] [--json]");
        return 0;
    }

    let mut workspace = PathBuf::from(".");
    let mut store: Option<PathBuf> = None;
    let mut label = String::from("manual");
    let mut snap_id: Option<String> = None;
    let mut rel_paths: Vec<String> = Vec::new();
    let mut dry_run = false;
    let mut json = false;

    let mut iter = args[1..].iter();
    while let Some(arg) = iter.next() {
        match arg.to_str() {
            Some("--workspace") => {
                let Some(v) = iter.next() else {
                    eprintln!("aegis-dock timemachine: --workspace requires a path");
                    return 2;
                };
                workspace = PathBuf::from(v);
            }
            Some("--store") => {
                let Some(v) = iter.next() else {
                    eprintln!("aegis-dock timemachine: --store requires a path");
                    return 2;
                };
                store = Some(PathBuf::from(v));
            }
            Some("--label") => {
                let Some(v) = iter.next() else {
                    eprintln!("aegis-dock timemachine: --label requires a value");
                    return 2;
                };
                label = v.to_string_lossy().into_owned();
            }
            Some("--id") => {
                let Some(v) = iter.next() else {
                    eprintln!("aegis-dock timemachine: --id requires a snapshot ID");
                    return 2;
                };
                snap_id = Some(v.to_string_lossy().into_owned());
            }
            Some("--path") => {
                let Some(v) = iter.next() else {
                    eprintln!("aegis-dock timemachine: --path requires a relative path");
                    return 2;
                };
                rel_paths.push(v.to_string_lossy().into_owned());
            }
            Some("--dry-run") => dry_run = true,
            Some("--json") => json = true,
            Some("--help") | Some("-h") => {
                println!("aegis-dock timemachine <snapshot|list|diff|restore> [--workspace DIR] [--label TEXT] [--id SNAP_ID] [--path REL]... [--dry-run] [--store DIR] [--json]");
                return 0;
            }
            _ => {
                eprintln!("aegis-dock timemachine: unknown argument");
                return 2;
            }
        }
    }

    match sub {
        "snapshot" => match aegis_timemachine::create_snapshot(
            &workspace,
            store.as_deref(),
            &label,
            None,
        ) {
            Ok(snap) => {
                if json {
                    if let Ok(out) = serde_json::to_string_pretty(&snap) {
                        println!("{out}");
                    }
                } else {
                    println!(
                        "AegisDock TimeMachine Snapshot: {} | files={} bytes={} skipped_denylist={} skipped_weights={} skipped_oversized={} pruned={} label={}",
                        snap.id,
                        snap.file_count,
                        snap.total_bytes,
                        snap.skipped_denylist,
                        snap.skipped_model_weights,
                        snap.skipped_oversized,
                        snap.pruned_snapshots,
                        snap.label
                    );
                }
                0
            }
            Err(err) => {
                eprintln!("aegis-dock timemachine snapshot: {err}");
                2
            }
        },
        "list" => match aegis_timemachine::list_snapshots(&workspace, store.as_deref()) {
            Ok(items) => {
                if json {
                    if let Ok(out) = serde_json::to_string_pretty(&items) {
                        println!("{out}");
                    }
                } else {
                    println!("AegisDock TimeMachine Snapshots ({}):", items.len());
                    for s in &items {
                        println!(
                            "  {} | files={} bytes={} pre_restore={} | {}",
                            s.id, s.file_count, s.total_bytes, s.pre_restore, s.label
                        );
                    }
                }
                0
            }
            Err(err) => {
                eprintln!("aegis-dock timemachine list: {err}");
                2
            }
        },
        "diff" => {
            let Some(id) = snap_id else {
                eprintln!("aegis-dock timemachine diff: --id is required");
                return 2;
            };
            match aegis_timemachine::diff_snapshot(&workspace, store.as_deref(), &id) {
                Ok(diff) => {
                    if json {
                        if let Ok(out) = serde_json::to_string_pretty(&diff) {
                            println!("{out}");
                        }
                    } else {
                        println!(
                            "AegisDock TimeMachine Diff ({}): modified={} deleted={} added={}",
                            diff.snapshot_id,
                            diff.modified.len(),
                            diff.deleted.len(),
                            diff.added.len()
                        );
                        for d in &diff.modified {
                            println!("  ~ {} ({:+} bytes)", d.path, d.delta_bytes);
                        }
                        for d in &diff.deleted {
                            println!("  - {} (-{} bytes)", d.path, d.old_bytes);
                        }
                        for d in &diff.added {
                            println!("  + {} (+{} bytes)", d.path, d.new_bytes);
                        }
                    }
                    0
                }
                Err(err) => {
                    eprintln!("aegis-dock timemachine diff: {err}");
                    2
                }
            }
        }
        "restore" => {
            let Some(id) = snap_id else {
                eprintln!("aegis-dock timemachine restore: --id is required");
                return 2;
            };
            let opt_paths = (!rel_paths.is_empty()).then_some(rel_paths.as_slice());
            match aegis_timemachine::restore_snapshot(
                &workspace,
                store.as_deref(),
                &id,
                opt_paths,
                dry_run,
            ) {
                Ok(report) => {
                    if json {
                        if let Ok(out) = serde_json::to_string_pretty(&report) {
                            println!("{out}");
                        }
                    } else {
                        println!(
                            "AegisDock TimeMachine Restore ({}, dry_run={}, selective={}): restored={} removed={} unchanged={} skipped_reparse={}",
                            report.snapshot_id,
                            report.dry_run,
                            report.selective,
                            report.restored_files,
                            report.removed_files,
                            report.unchanged_files,
                            report.skipped_reparse
                        );
                        if let Some(pre) = &report.pre_restore_snapshot {
                            println!("  pre-restore-safety snapshot: {}", pre.id);
                        }
                    }
                    0
                }
                Err(err) => {
                    eprintln!("aegis-dock timemachine restore: {err}");
                    2
                }
            }
        }
        _ => {
            eprintln!("aegis-dock timemachine: unknown subcommand '{sub}'");
            2
        }
    }
}

fn run_portwatch(args: &[OsString]) -> i32 {
    let mut json = false;
    let mut kill_pid: Option<u32> = None;
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        match arg.to_str() {
            Some("--json") => json = true,
            Some("--kill") => {
                let Some(val) = iter
                    .next()
                    .and_then(|v| v.to_str())
                    .and_then(|s| s.parse::<u32>().ok())
                else {
                    eprintln!("aegis-dock portwatch: --kill requires a valid numeric PID");
                    return 2;
                };
                kill_pid = Some(val);
            }
            Some("--help") | Some("-h") => {
                println!("aegis-dock portwatch [--json] [--kill PID]");
                return 0;
            }
            _ => {
                eprintln!("aegis-dock portwatch: unknown argument");
                return 2;
            }
        }
    }

    if let Some(pid) = kill_pid {
        return match aegis_portwatch::terminate_pid(pid) {
            Ok(res) => {
                if json {
                    if let Ok(out) = serde_json::to_string_pretty(&res) {
                        println!("{out}");
                    }
                } else {
                    println!(
                        "AegisDock PortWatch: terminated {} (PID {})",
                        res.process_name, res.pid
                    );
                }
                0
            }
            Err(err) => {
                if json {
                    let payload = serde_json::json!({
                        "pid": pid,
                        "status": "blocked",
                        "error": err,
                    });
                    if let Ok(out) = serde_json::to_string_pretty(&payload) {
                        println!("{out}");
                    }
                } else {
                    eprintln!("aegis-dock portwatch: {err}");
                }
                1
            }
        };
    }

    let report = aegis_portwatch::scan_listening_ports();
    if json {
        match serde_json::to_string_pretty(&report) {
            Ok(out) => println!("{out}"),
            Err(err) => {
                eprintln!("aegis-dock portwatch: {err}");
                return 2;
            }
        }
        return 0;
    }
    println!(
        "AegisDock PortWatch: total={} high={} medium={} safe={}",
        report.total_count, report.high_count, report.medium_count, report.safe_count
    );
    for p in &report.ports {
        println!(
            "[{:?}] {:3} {:>22}:{:<5} pid={:<6} {:20} {:>6}KB {}{}",
            p.risk,
            p.protocol,
            p.local_addr,
            p.port,
            p.pid,
            p.process_name,
            p.memory_kb,
            if p.protected { "[PROTECTED] " } else { "" },
            p.reason
        );
    }
    0
}
