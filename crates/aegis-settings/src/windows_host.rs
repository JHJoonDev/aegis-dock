//! Native event loop and WebView2 hosting.
use crate::native::{self, Catalog};
use aegis_core::config::DockConfig;
use aegis_settings::{Message, Outcome, SettingsState};
use serde_json::{json, Value};
use std::path::PathBuf;
use std::time::{Duration, Instant};
use tao::platform::windows::{IconExtWindows, WindowExtWindows};
use tao::{
    dpi::LogicalSize,
    event::{Event, WindowEvent},
    event_loop::{ControlFlow, EventLoopBuilder, EventLoopProxy},
    window::WindowBuilder,
};
use webview2_com::{
    CapturePreviewCompletedHandler,
    Microsoft::Web::WebView2::Win32::COREWEBVIEW2_CAPTURE_PREVIEW_IMAGE_FORMAT_PNG,
};
use windows::{
    core::PCWSTR,
    Win32::{
        System::Com::{IStream, STGM_CREATE, STGM_SHARE_EXCLUSIVE, STGM_WRITE},
        UI::Shell::SHCreateStreamOnFileEx,
    },
};
use wry::{WebContext, WebView, WebViewBuilder, WebViewExtWindows};

const PAGES: [&str; 14] = [
    "general",
    "icons",
    "position",
    "skins",
    "labels",
    "behavior",
    "items",
    "import",
    "fw-audit",
    "fw-mcp",
    "fw-gitguard",
    "fw-gc",
    "fw-ledger",
    "fw-rewind",
];

fn native_title(config: &DockConfig) -> &'static str {
    aegis_settings::native_labels::window_title(&config.ui_language, native::system_language())
}
enum AppEvent {
    Ipc(String),
    Captured(Result<(), String>),
}
struct Options {
    path: PathBuf,
    smoke: bool,
    screens: Option<PathBuf>,
}
fn options() -> Result<Options, String> {
    let mut options = Options {
        path: DockConfig::default_path(),
        smoke: false,
        screens: None,
    };
    let mut args = std::env::args_os().skip(1);
    while let Some(arg) = args.next() {
        match arg.to_str() {
            Some("--config") => {
                options.path = args.next().ok_or("--config 경로가 필요합니다.")?.into()
            }
            Some("--smoke") => options.smoke = true,
            Some("--screens") => {
                options.screens = Some(
                    args.next()
                        .ok_or("--screens 디렉터리가 필요합니다.")?
                        .into(),
                )
            }
            Some("--help") | Some("-h") => {
                println!("aegis-dock-settings [--config PATH] [--smoke] [--screens DIRECTORY]");
                std::process::exit(0);
            }
            _ => return Err(format!("알 수 없는 인수: {}", arg.to_string_lossy())),
        }
    }
    Ok(options)
}
fn emit(webview: &WebView, value: Value) {
    if let Err(error) = webview.evaluate_script(&format!(
        "window.receive({});",
        aegis_settings::javascript_payload(value)
    )) {
        eprintln!("WebView 메시지: {error}");
    }
}
fn normalize_repo_key(path: &std::path::Path) -> String {
    path.to_string_lossy()
        .trim_end_matches(['\\', '/'])
        .replace('/', "\\")
        .to_ascii_lowercase()
}

fn is_watched_repo(watched: &[std::path::PathBuf], target: &std::path::Path) -> bool {
    let key = normalize_repo_key(target);
    !key.is_empty() && watched.iter().any(|p| normalize_repo_key(p) == key)
}

fn is_allowed_hardening_action(action: &aegis_audit::HardeningAction) -> bool {
    let Ok(requested) = serde_json::to_value(action) else {
        return false;
    };
    let report = aegis_audit::audit_default();
    report.findings.iter().any(|finding| {
        finding
            .action
            .as_ref()
            .and_then(|candidate| serde_json::to_value(candidate).ok())
            .is_some_and(|val| val == requested)
    })
}

fn firewall_snapshot(state: &SettingsState, include_stage2: bool, notice: Option<String>) -> Value {
    let audit = aegis_audit::audit_default();
    let mcp = aegis_mcp_guard::scan_default(None);
    let repos: Vec<_> = state
        .config
        .firewall
        .watched_repos
        .iter()
        .map(|p| aegis_gitguard::inspect_repo(p))
        .collect();
    let gc_opts = aegis_gc::GcOptions::default_for_current_user(
        state.config.firewall.watched_repos.clone(),
        include_stage2 || state.config.firewall.gc_stage2_enabled,
        state.config.firewall.gc_min_age_minutes,
        state.config.firewall.gc_use_recycle_bin,
    );
    let gc = aegis_gc::plan_gc(&gc_opts);
    let ledger = aegis_ledger::analyze_default(state.config.firewall.ledger_days, &[]);
    let rewind_ws = state
        .config
        .firewall
        .watched_repos
        .first()
        .cloned()
        .or_else(|| std::env::current_dir().ok());
    let (rewind_ws_name, rewind_snapshots, tm_snapshots) = match rewind_ws {
        Some(ref ws) => {
            let name = ws
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("workspace")
                .to_owned();
            let store = aegis_rewind::default_store_dir(ws);
            let snaps = aegis_rewind::list_snapshots(ws, &store).unwrap_or_default();
            let tm_snaps = aegis_timemachine::list_snapshots(ws, None).unwrap_or_default();
            (name, snaps, tm_snaps)
        }
        None => ("workspace".to_owned(), Vec::new(), Vec::new()),
    };
    let portwatch = aegis_portwatch::scan_listening_ports();
    let proxy_snippet = serde_json::to_string_pretty(&json!({
        "mcpServers": {
            "aegis-guarded-server": {
                "command": "aegis-dock.exe",
                "args": [
                    "mcp-proxy",
                    "--target",
                    "npx",
                    "--",
                    "@modelcontextprotocol/server-filesystem",
                    "."
                ]
            }
        }
    }))
    .unwrap_or_default();
    json!({
        "kind": "firewall",
        "data": {
            "audit": audit,
            "mcp": mcp,
            "repos": repos,
            "gc": gc,
            "ledger": ledger,
            "rewind": {
                "workspace": rewind_ws_name,
                "snapshots": rewind_snapshots,
                "proxy_snippet": proxy_snippet,
            },
            "timemachine": {
                "workspace": rewind_ws_name,
                "snapshots": tm_snapshots,
            },
            "portwatch": portwatch,
            "notice": notice,
        }
    })
}

fn refresh(webview: &WebView, state: &SettingsState, catalog: &Catalog) {
    emit(
        webview,
        json!({"kind":"state", "data":{
        "config":state.config, "preferences":{"language":state.config.ui_language}, "path":state.path,
        "system_language":native::system_language(),
            "monitors":catalog.monitors, "skins":catalog.skins,
        "bundled_fonts":catalog.bundled_fonts,
            "startup":native::startup_enabled(), "import_preview":state.import_preview, "last_backup":state.last_backup,
        }}),
    );
    emit(webview, firewall_snapshot(state, false, None));
}
fn capture(
    webview: &WebView,
    path: &std::path::Path,
    proxy: EventLoopProxy<AppEvent>,
) -> Result<(), String> {
    let wide: Vec<u16> = path
        .as_os_str()
        .to_string_lossy()
        .encode_utf16()
        .chain(Some(0))
        .collect();
    unsafe {
        let stream = SHCreateStreamOnFileEx(
            PCWSTR(wide.as_ptr()),
            (STGM_CREATE | STGM_WRITE | STGM_SHARE_EXCLUSIVE).0,
            0,
            true,
            None::<&IStream>,
        )
        .map_err(|error| error.to_string())?;
        let held_stream = stream.clone();
        let callback = CapturePreviewCompletedHandler::create(Box::new(move |result| {
            drop(held_stream);
            let _ = proxy.send_event(AppEvent::Captured(
                result.map_err(|error| error.to_string()),
            ));
            Ok(())
        }));
        webview
            .webview()
            .CapturePreview(
                COREWEBVIEW2_CAPTURE_PREVIEW_IMAGE_FORMAT_PNG,
                &stream,
                &callback,
            )
            .map_err(|error| error.to_string())?;
    }
    Ok(())
}
pub fn run() -> Result<(), String> {
    let options = options()?;
    let mut state = SettingsState::load(options.path)?;
    let mut catalog = Catalog::discover(&state.config.appearance.hidden_skins);
    let mut show_hidden_skins = false;
    if let Some(path) = &options.screens {
        std::fs::create_dir_all(path).map_err(|error| error.to_string())?;
    }
    let event_loop = EventLoopBuilder::<AppEvent>::with_user_event().build();
    let proxy = event_loop.create_proxy();
    let window_icon = tao::window::Icon::from_resource(1, None)
        .map_err(|error| format!("브랜드 아이콘을 불러올 수 없습니다: {error}"))?;
    let window = WindowBuilder::new()
        .with_window_icon(Some(window_icon))
        .with_title(native_title(&state.config))
        .with_inner_size(LogicalSize::new(
            1080.0,
            if options.screens.is_some() {
                1080.0
            } else {
                820.0
            },
        ))
        .with_min_inner_size(LogicalSize::new(800.0, 620.0))
        .build(&event_loop)
        .map_err(|error| error.to_string())?;
    let mut context = WebContext::new(Some(std::env::temp_dir().join("AegisDock-WebView2")));
    let mut css = include_str!("../ui/style.css").to_owned();
    if let Some(accent) = &catalog.accent {
        css.push_str(&format!(
            "\n@media(prefers-color-scheme:light){{:root{{--accent:{accent};}}}}"
        ));
    }
    let html = include_str!("../ui/index.html")
        .replace(
            "<!--BRAND-->",
            include_str!("../../../assets/brand/aegis-dock.svg"),
        )
        .replace("/*STYLE*/", &css)
        .replace(
            "/*SCRIPT*/",
            &format!(
                "{}\n{}\n{}",
                include_str!("../ui/skin-preview.js"),
                include_str!("../ui/hotkey-recorder.js"),
                include_str!("../ui/app.js")
            ),
        );
    let ipc_proxy = proxy.clone();
    let webview = WebViewBuilder::new_with_web_context(&mut context)
        .with_html(html)
        .with_ipc_handler(move |request| {
            let _ = ipc_proxy.send_event(AppEvent::Ipc(request.body().clone()));
        })
        .with_navigation_handler(|url| url == "about:blank" || url.starts_with("data:text/html"))
        .with_new_window_req_handler(|_, _| wry::NewWindowResponse::Deny)
        .with_devtools(cfg!(debug_assertions))
        .build(&window)
        .map_err(|error| format!("WebView2를 시작할 수 없습니다: {error}"))?;
    let started = Instant::now();
    let mut ready = false;
    let mut review_index = 0;
    let mut last_poll = Instant::now();
    let mut retry_after = Instant::now();
    event_loop.run(move |event, _, control_flow| {
        *control_flow = ControlFlow::WaitUntil(Instant::now() + Duration::from_millis(50));
        match event {
            Event::UserEvent(AppEvent::Ipc(body)) => {
                let result = (|| -> Result<(), String> {
                    let message: Message =
                        serde_json::from_str(&body).map_err(|error| error.to_string())?;
                    match message {
                        Message::BrowseIcon { id, field } => {
                            let initial = aegis_settings::icon_selection::initial_path(&state.config, id, field)?;
                            let korean = aegis_settings::native_labels::use_korean(
                                &state.config.ui_language, native::system_language());
                            // Owner-modal COM dialog runs on this event-loop thread, not the IPC callback.
                            let selected = crate::icon_picker::choose(
                                windows::Win32::Foundation::HWND(window.hwnd() as *mut _),
                                initial.as_deref(), korean)?;
                            if aegis_settings::icon_selection::apply_selection(&mut state, id, field, selected)? {
                                state.flush(true)?;
                                window.set_title(native_title(&state.config));
                                emit(&webview, json!({"kind":"saved", "config":state.config}));
                                refresh(&webview, &state, &catalog);
                            }
                        }
                        Message::BrowseIconDirectory {} => {
                            let korean = aegis_settings::native_labels::use_korean(
                                &state.config.ui_language, native::system_language());
                            let selected = crate::icon_picker::choose_directory(
                                windows::Win32::Foundation::HWND(window.hwnd() as *mut _),
                                state.config.icon_directory.as_deref(), korean)?;
                            if let Some(path) = selected {
                                if !path.is_dir() {
                                    return Err("선택한 폴더를 찾을 수 없습니다.".into());
                                }
                                state.handle(Message::Set {
                                    path: "icon_directory".into(),
                                    value: json!(path),
                                })?;
                                state.flush(true)?;
                                emit(&webview, json!({"kind":"saved", "config":state.config}));
                                refresh(&webview, &state, &catalog);
                            }
                        }
                        Message::SmokeReady {} => {
                            if !ready {
                                ready = true;
                                if options.screens.is_some() {
                                    webview
                                        .evaluate_script(&format!(
                                            "window.reviewPage('{}');",
                                            PAGES[0]
                                        ))
                                        .map_err(|error| error.to_string())?;
                                } else if options.smoke {
                                    println!("settings smoke: loaded, rendered, IPC ready");
                                    *control_flow = ControlFlow::Exit;
                                }
                            }
                        }
                        Message::Capture { page } => {
                            if let Some(directory) = &options.screens {
                                if PAGES.get(review_index).copied() != Some(page.as_str()) {
                                    return Err("예상하지 못한 캡처 페이지입니다.".into());
                                }
                                capture(
                                    &webview,
                                    &directory.join(format!("{:02}-{page}.png", review_index + 1)),
                                    proxy.clone(),
                                )?;
                            }
                        }
                        Message::Startup { enabled } => {
                            let result = native::set_startup(enabled, &state.path);
                            emit(
                                &webview,
                                json!({"kind":"startup", "enabled":native::startup_enabled()}),
                            );
                            result?;
                        }
                        Message::LoadFont { id } => {
                            use base64::Engine;
                            let family_id = id.strip_suffix("_bold").unwrap_or(&id);
                            if let Some(font) = aegis_fonts::catalog().iter().find(|font| font.id == family_id) {
                                let loaded = std::env::current_exe().map_err(|error| error.to_string())
                                    .and_then(|exe| aegis_fonts::load_bytes_from_module(exe.with_file_name("aegis-dock.exe"), &id).map_err(|error| error.to_string()));
                                match loaded {
                                    Ok(bytes) => emit(&webview, json!({"kind":"font_data", "id":id, "family":font.family,
                                        "weight":if id.ends_with("_bold") {700} else {400},
                                        "url":format!("data:font/ttf;base64,{}", base64::engine::general_purpose::STANDARD.encode(bytes))})),
                                    Err(_) => emit(&webview, json!({"kind":"font_data", "id":id, "error":true})),
                                }
                            }
                        }
                        Message::ShowHiddenSkins { show } => {
                            show_hidden_skins = show;
                            catalog.skins = native::skin_catalog(&state.config.appearance.hidden_skins, show);
                            emit(&webview, json!({"kind":"skins", "skins":catalog.skins,"show_hidden":show}));
                        }
                        Message::FirewallRefresh {} => {
                            emit(&webview, firewall_snapshot(&state, false, None));
                        }
                        Message::FirewallHardenPreview { action } => {
                            if !is_allowed_hardening_action(&action) {
                                return Err("Refused: hardening action is not present in live audit findings.".into());
                            }
                            let preview = aegis_audit::preview_hardening(&action)?;
                            emit(
                                &webview,
                                json!({"kind": "firewall_preview", "action": action, "preview": preview}),
                            );
                        }
                        Message::FirewallHardenApply { action } => {
                            if !is_allowed_hardening_action(&action) {
                                return Err("Refused: hardening action is not present in live audit findings.".into());
                            }
                            let backup_dir = state
                                .path
                                .parent()
                                .unwrap_or_else(|| std::path::Path::new("."))
                                .join("backups");
                            let applied = aegis_audit::apply_hardening(&action, &backup_dir)?;
                            emit(
                                &webview,
                                firewall_snapshot(
                                    &state,
                                    false,
                                    Some(format!(
                                        "{} (backup: {})",
                                        applied.summary,
                                        applied
                                            .backup_path
                                            .file_name()
                                            .and_then(|n| n.to_str())
                                            .unwrap_or("backup")
                                    )),
                                ),
                            );
                        }
                        Message::FirewallAddRepo {} => {
                            let korean = aegis_settings::native_labels::use_korean(
                                &state.config.ui_language,
                                native::system_language(),
                            );
                            let selected = crate::icon_picker::choose_directory(
                                windows::Win32::Foundation::HWND(window.hwnd() as *mut _),
                                None,
                                korean,
                            )?;
                            if let Some(dir) = selected {
                                if !is_watched_repo(&state.config.firewall.watched_repos, &dir) {
                                    let dir_clone = dir.clone();
                                    let merged = DockConfig::update(&state.path, |cfg| {
                                        if !is_watched_repo(&cfg.firewall.watched_repos, &dir_clone) {
                                            cfg.firewall.watched_repos.push(dir_clone.clone());
                                        }
                                    })
                                    .map_err(|e| e.to_string())?;
                                    state.config = merged;
                                }
                                emit(&webview, json!({"kind":"saved", "config":state.config}));
                                emit(&webview, firewall_snapshot(&state, false, Some("Repository registered.".into())));
                            }
                        }
                        Message::FirewallArmRepo { path, dry_run } => {
                            if !is_watched_repo(&state.config.firewall.watched_repos, &path) {
                                return Err("Refused: repository path is not registered in watched_repos.".into());
                            }
                            let dock_exe = std::env::current_exe()
                                .map_err(|e| e.to_string())?
                                .with_file_name("aegis-dock.exe");
                            let res = aegis_gitguard::arm_repo(&path, &dock_exe, dry_run)?;
                            emit(&webview, firewall_snapshot(&state, false, Some(res.message)));
                        }
                        Message::FirewallDisarmRepo { path, dry_run } => {
                            if !is_watched_repo(&state.config.firewall.watched_repos, &path) {
                                return Err("Refused: repository path is not registered in watched_repos.".into());
                            }
                            let res = aegis_gitguard::disarm_repo(&path, dry_run)?;
                            emit(&webview, firewall_snapshot(&state, false, Some(res.message)));
                        }
                        Message::FirewallScanRepo { path } => {
                            if !is_watched_repo(&state.config.firewall.watched_repos, &path) {
                                return Err("Refused: repository path is not registered in watched_repos.".into());
                            }
                            let report = aegis_gitguard::scan_range(&path, "HEAD")?;
                            let msg = if report.is_clean() {
                                format!(
                                    "Redacted scan clean ({} commit(s), 0 findings).",
                                    report.checked_commits
                                )
                            } else {
                                format!(
                                    "Redacted scan flagged {} group(s) across {} commit(s).",
                                    report.findings.len(),
                                    report.checked_commits
                                )
                            };
                            emit(&webview, firewall_snapshot(&state, false, Some(msg)));
                        }
                        Message::FirewallGcPreview { include_stage2 } => {
                            emit(
                                &webview,
                                firewall_snapshot(
                                    &state,
                                    include_stage2,
                                    Some("Dry-run cache preview refreshed.".into()),
                                ),
                            );
                        }
                        Message::FirewallGcApply { include_stage2 } => {
                            let opts = aegis_gc::GcOptions::default_for_current_user(
                                state.config.firewall.watched_repos.clone(),
                                include_stage2,
                                state.config.firewall.gc_min_age_minutes,
                                state.config.firewall.gc_use_recycle_bin,
                            );
                            let res = aegis_gc::apply_gc(&opts);
                            let msg = if res.status == "skipped_busy" {
                                "Blocked: Active AI coding session detected (Fail-Closed).".into()
                            } else if res.reclaimed_items > 0 {
                                format!(
                                    "Reclaimed {} item(s) ({} bytes, recycle_bin={}).",
                                    res.reclaimed_items, res.reclaimed_bytes, res.used_recycle_bin
                                )
                            } else {
                                "No eligible cache items to clean.".into()
                            };
                            emit(&webview, firewall_snapshot(&state, include_stage2, Some(msg)));
                        }
                        Message::FirewallRewindSave { workspace, label } => {
                            let target_ws = workspace
                                .filter(|p| is_watched_repo(&state.config.firewall.watched_repos, p))
                                .or_else(|| state.config.firewall.watched_repos.first().cloned())
                                .or_else(|| std::env::current_dir().ok())
                                .ok_or_else(|| "No workspace available for Rewind snapshot.".to_owned())?;
                            let store = aegis_rewind::default_store_dir(&target_ws);
                            let lbl = label.unwrap_or_else(|| "console-quick-save".to_owned());
                            let summary = aegis_rewind::save_snapshot(&target_ws, &store, &lbl)
                                .map_err(|e| e.to_string())?;
                            let msg = format!(
                                "Rewind snapshot saved: {} ({} files, {} bytes).",
                                summary.id, summary.file_count, summary.total_bytes
                            );
                            emit(&webview, firewall_snapshot(&state, false, Some(msg)));
                        }
                        Message::FirewallTimemachineSnapshot { workspace, label } => {
                            let target_ws = workspace
                                .filter(|p| is_watched_repo(&state.config.firewall.watched_repos, p))
                                .or_else(|| state.config.firewall.watched_repos.first().cloned())
                                .or_else(|| std::env::current_dir().ok())
                                .ok_or_else(|| "No workspace available for TimeMachine snapshot.".to_owned())?;
                            let lbl = label.unwrap_or_else(|| "console-snapshot".to_owned());
                            let snap = aegis_timemachine::create_snapshot(&target_ws, None, &lbl, None)
                                .map_err(|e| e.to_string())?;
                            let msg = format!(
                                "TimeMachine snapshot created: {} ({} files, {} bytes).",
                                snap.id, snap.file_count, snap.total_bytes
                            );
                            emit(&webview, firewall_snapshot(&state, false, Some(msg)));
                        }
                        Message::FirewallTimemachineRestore {
                            workspace,
                            snapshot_id,
                            rel_paths,
                            dry_run,
                        } => {
                            let target_ws = workspace
                                .filter(|p| is_watched_repo(&state.config.firewall.watched_repos, p))
                                .or_else(|| state.config.firewall.watched_repos.first().cloned())
                                .or_else(|| std::env::current_dir().ok())
                                .ok_or_else(|| "No workspace available for TimeMachine restore.".to_owned())?;
                            let report = aegis_timemachine::restore_snapshot(
                                &target_ws,
                                None,
                                &snapshot_id,
                                rel_paths.as_deref(),
                                dry_run,
                            )
                            .map_err(|e| e.to_string())?;
                            let safety_note = report
                                .pre_restore_snapshot
                                .as_ref()
                                .map(|s| format!(" (pre-restore-safety: {})", s.id))
                                .unwrap_or_default();
                            let msg = format!(
                                "TimeMachine restored {}: {} restored, {} unchanged{}.",
                                report.snapshot_id,
                                report.restored_files,
                                report.unchanged_files,
                                safety_note
                            );
                            emit(&webview, firewall_snapshot(&state, false, Some(msg)));
                        }
                        Message::FirewallPortwatchKill { pid } => {
                            let msg = match aegis_portwatch::terminate_pid(pid) {
                                Ok(res) => format!(
                                    "Terminated {} (PID {}).",
                                    res.process_name, res.pid
                                ),
                                Err(err) => err,
                            };
                            emit(&webview, firewall_snapshot(&state, false, Some(msg)));
                        }
                        Message::CheckHotkey { value, request_id } => {
                            let checked = (|| -> Result<(Option<String>, bool), String> {
                                let shortcut = aegis_settings::canonical_hotkey(value.as_deref())?;
                                let current = DockConfig::load(&state.path).map_err(|error| error.to_string())?;
                                let unchanged = shortcut == aegis_settings::canonical_hotkey(current.behavior.hotkey_toggle.as_deref()).unwrap_or_default();
                                if !unchanged {
                                    if let Some(shortcut) = &shortcut {
                                        let key = aegis_core::hotkey::Hotkey::parse(shortcut).map_err(|error| error.to_string())?;
                                        native::probe_hotkey(windows::Win32::Foundation::HWND(window.hwnd() as *mut _), key)?;
                                    }
                                }
                                state.handle(Message::Set { path: "behavior.hotkey_toggle".into(), value: json!(shortcut) })?;
                                Ok((shortcut, unchanged))
                            })();
                            match checked {
                                Ok((shortcut, unchanged)) => emit(&webview, json!({"kind":"hotkey_result", "request_id":request_id,
                                    "accepted":true,"value":shortcut,"unchanged":unchanged})),
                                Err(error) => emit(&webview, json!({"kind":"hotkey_result", "request_id":request_id,
                                    "accepted":false,"message":error,"value":state.config.behavior.hotkey_toggle})),
                            }
                        }
                        message => match state.handle(message)? {
                            Outcome::Refresh => refresh(&webview, &state, &catalog),
                            Outcome::ImportPreview => emit(
                                &webview,
                                json!({"kind":"import_preview", "config":state.import_preview}),
                            ),
                            Outcome::Changed => {
                                window.set_title(native_title(&state.config));
                                if let Some(backup) = &state.last_backup {
                                    emit(&webview, json!({"kind":"backup", "path":backup}));
                                }
                            }
                            Outcome::Native => {}
                        },
                    }
                    Ok(())
                })();
                if let Err(error) = result {
                    emit(&webview, json!({"kind":"error", "message":error}));
                }
            }
            Event::UserEvent(AppEvent::Captured(result)) => {
                if let Err(error) = result {
                    eprintln!("capture failed: {error}");
                    *control_flow = ControlFlow::ExitWithCode(1);
                } else {
                    println!("captured {}", PAGES[review_index]);
                    review_index += 1;
                    if let Some(page) = PAGES.get(review_index) {
                        if *page == "import" {
                            let _ = state.handle(Message::PreviewImport { path: None });
                            refresh(&webview, &state, &catalog);
                        }
                        let _ = webview.evaluate_script(&format!("window.reviewPage('{page}');"));
                    } else {
                        *control_flow = ControlFlow::Exit;
                    }
                }
            }
            Event::WindowEvent {
                event: WindowEvent::CloseRequested,
                ..
            } => match state.flush(true) {
                Ok(_) => *control_flow = ControlFlow::Exit,
                Err(error) => emit(&webview, json!({"kind":"error", "message":error})),
            },
            Event::MainEventsCleared => {
                if Instant::now() >= retry_after {
                    match state.flush(false) {
                        Ok(true) => {
                            window.set_title(native_title(&state.config));
                            emit(&webview, json!({"kind":"saved", "config":state.config}));
                        }
                        Ok(false) => {}
                        Err(error) => {
                            emit(&webview, json!({"kind":"error", "message":error}));
                            retry_after = Instant::now() + Duration::from_secs(3);
                        }
                    }
                }
                if last_poll.elapsed() >= Duration::from_millis(500) {
                    last_poll = Instant::now();
                    match state.poll_external() {
                        Ok(true) => {
                            window.set_title(native_title(&state.config));
                            catalog.skins = native::skin_catalog(&state.config.appearance.hidden_skins, show_hidden_skins);
                            refresh(&webview, &state, &catalog);
                        }
                        Ok(false) => {}
                        Err(error) => emit(&webview, json!({"kind":"error", "message":error})),
                    }
                }
                if (options.smoke || options.screens.is_some())
                    && started.elapsed() > Duration::from_secs(45)
                {
                    eprintln!("settings smoke timed out before page rendering/capture completed");
                    *control_flow = ControlFlow::ExitWithCode(1);
                }
            }
            _ => {}
        }
    });
}
