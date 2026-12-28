pub mod blockcheck;
pub mod cleanup;
pub mod commands;
pub mod config;
pub mod dns;
pub mod dnscrypt;
pub mod lan;
pub mod models;
pub mod service;
pub mod updater;
pub mod zapret;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use sysinfo::Networks;
use tauri::{Emitter, Manager, RunEvent, WindowEvent};
use tracing::{info, warn};

use crate::blockcheck::BlockcheckRunner;
use crate::commands::AppState;
use crate::config::ConfigService;
use crate::dns::DnsManager;
use crate::dnscrypt::DnscryptManager;
use crate::lan::LanShareManager;
use crate::models::TrafficSnapshot;
use crate::service::WindowsServiceManager;
#[cfg(target_os = "macos")]
use crate::zapret::kill_process_tree_by_name;
use crate::zapret::ZapretProcessManager;

fn init_logging(logs_dir: &std::path::Path) {
    use tracing_appender::rolling::{RollingFileAppender, Rotation};

    let _ = std::fs::create_dir_all(logs_dir);
    let appender = RollingFileAppender::builder()
        .rotation(Rotation::DAILY)
        .filename_prefix("zapret-tr.log")
        .build(logs_dir);

    if let Ok(file_appender) = appender {
        let (non_blocking, guard) = tracing_appender::non_blocking(file_appender);
        // Keep the writer guard alive for process lifetime.
        Box::leak(Box::new(guard));

        let _ = tracing_subscriber::fmt()
            .with_writer(non_blocking)
            .with_ansi(false)
            .try_init();
    } else {
        // Never fall back to unhardened user %TEMP% or world-writable /tmp.
        let _ = tracing_subscriber::fmt().with_ansi(false).try_init();
    }
}

pub fn run() {
    tauri::Builder::default()
        // Register single-instance FIRST so duplicate launches exit immediately.
        .plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| {
            if let Some(win) = app.get_webview_window("main") {
                let _ = win.unminimize();
                let _ = win.show();
                let _ = win.set_focus();
            }
        }))
        .plugin(tauri_plugin_opener::init())
        .setup(|app| {
            // Harden data directory BEFORE creating logs_dir or initializing logging (auto-heals v1.0.9 ACL lockout).
            // Refuse BEFORE touching logs_dir if hardening fails so elevated Windows never follows a rejected junction.
            let (data_dir, logs_dir, harden_res) = ConfigService::prepare_data_dirs();
            if let Err(err) = harden_res {
                let _ = tracing_subscriber::fmt().with_ansi(false).try_init();
                tracing::error!("Refusing to start with unsafe data directory {:?}: {}", data_dir, err);
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    format!("Unsafe data directory ({}): {}", data_dir.display(), err),
                )
                .into());
            }
            init_logging(&logs_dir);
            info!("ZapretDPI-TR (Rust/Tauri v2, Zapret2 v1.0.9) starting...");

            let res_dir = app.path().resource_dir().ok();
            // Defer heavy runtime/bin sync (446+ Cygwin/Blockcheck files) off the main GUI thread so the window
            // paints instantaneously with zero "Not Responding" stall.
            let config = ConfigService::new_with_dirs(data_dir, logs_dir, res_dir, true, true);

            let process_manager = ZapretProcessManager::new(config.clone());
            let service_manager = WindowsServiceManager::new(config.clone(), process_manager.clone());
            let dns_manager = DnsManager::new(config.clone());
            let dnscrypt_manager = DnscryptManager::new(config.clone(), dns_manager.clone());
            let lan_manager = LanShareManager::new(config.clone());
            let blockcheck = BlockcheckRunner::new(config.clone());

            let state = AppState {
                config: config.clone(),
                process_manager,
                service_manager,
                dns_manager,
                dnscrypt_manager,
                lan_manager,
                blockcheck,
                lifecycle_lock: Arc::new(tokio::sync::Mutex::new(())),
            };

            app.manage(state.clone());

            // Show the main window now that fast setup & AppState registration are complete.
            if let Some(win) = app.get_webview_window("main") {
                let _ = win.show();
                let _ = win.set_focus();
            }

            // Background task 0: sync bundled runtime binaries off the main GUI thread.
            let handle_sync = app.handle().clone();
            let config_sync = config;
            std::thread::spawn(move || {
                config_sync.ensure_runtime_binaries();
                let _ = handle_sync.emit("dashboard-dirty", ());
            });

            // Route macOS Cmd+Q through WindowEvent::CloseRequested so the closing overlay & auth-cancel abort work identically to Close (X).
            #[cfg(target_os = "macos")]
            {
                use tauri::menu::{Menu, MenuItem, PredefinedMenuItem, Submenu};
                if let Ok(quit_item) = MenuItem::with_id(
                    app,
                    "custom_quit",
                    "Quit ZapretDPI-TR",
                    true,
                    Some("CmdOrCtrl+Q"),
                ) {
                    if let Ok(app_submenu) = Submenu::with_items(
                        app,
                        "ZapretDPI-TR",
                        true,
                        &[
                            &PredefinedMenuItem::hide(app, None).unwrap(),
                            &PredefinedMenuItem::hide_others(app, None).unwrap(),
                            &PredefinedMenuItem::show_all(app, None).unwrap(),
                            &PredefinedMenuItem::separator(app).unwrap(),
                            &quit_item,
                        ],
                    ) {
                        if let Ok(edit_submenu) = Submenu::with_items(
                            app,
                            "Edit",
                            true,
                            &[
                                &PredefinedMenuItem::undo(app, None).unwrap(),
                                &PredefinedMenuItem::redo(app, None).unwrap(),
                                &PredefinedMenuItem::separator(app).unwrap(),
                                &PredefinedMenuItem::cut(app, None).unwrap(),
                                &PredefinedMenuItem::copy(app, None).unwrap(),
                                &PredefinedMenuItem::paste(app, None).unwrap(),
                                &PredefinedMenuItem::select_all(app, None).unwrap(),
                            ],
                        ) {
                            if let Ok(menu) = Menu::with_items(app, &[&app_submenu, &edit_submenu]) {
                                let _ = app.set_menu(menu);
                            }
                        }
                    }
                }
                app.on_menu_event(|app_handle, ev| {
                    if ev.id().as_ref() == "custom_quit" {
                        if let Some(win) = app_handle.get_webview_window("main") {
                            let _ = win.close();
                        } else {
                            app_handle.exit(0);
                        }
                    }
                });
            }

            // Background task 1: live network traffic ticker (1 Hz)
            let handle_traffic = app.handle().clone();
            std::thread::spawn(move || {
                let Ok(mut networks) = Networks::new_with_refreshed_list() else {
                    warn!("Could not initialize sysinfo::Networks for traffic monitor.");
                    return;
                };
                loop {
                    std::thread::sleep(Duration::from_secs(1));
                    networks.refresh(true);
                    let mut down = 0u64;
                    let mut up = 0u64;
                    for (name, data) in &networks {
                        if is_ignored_interface(&name.to_string_lossy()) {
                            continue;
                        }
                        down = down.saturating_add(data.received());
                        up = up.saturating_add(data.transmitted());
                    }
                    let snap = TrafficSnapshot {
                        down_bytes_per_sec: down,
                        up_bytes_per_sec: up,
                        is_active: down > 1000 || up > 1000,
                    };
                    let _ = handle_traffic.emit("traffic-update", snap);
                }
            });

            // Background task 2: startup check + periodic DNSCrypt health + sleep/wake recovery
            let handle_bg = app.handle().clone();
            let bg_state = state.clone();
            tauri::async_runtime::spawn(async move {
                // Startup DNSCrypt recovery check
                if bg_state.dnscrypt_manager.check_and_recover_dns().await {
                    let _ = handle_bg.emit("dns-fallback", ());
                    let _ = handle_bg.emit("dashboard-dirty", ());
                }

                let mut last_wall = SystemTime::now();
                let mut last_mono = Instant::now();
                let mut last_net_up = tokio::task::spawn_blocking(has_active_network)
                    .await
                    .unwrap_or(true);

                loop {
                    tokio::time::sleep(Duration::from_secs(5)).await;

                    // Periodic DNSCrypt health check (internally throttled to 30s)
                    if bg_state.dnscrypt_manager.periodic_health_check().await {
                        let _ = handle_bg.emit("dns-fallback", ());
                        let _ = handle_bg.emit("dashboard-dirty", ());
                    }

                    // Detect sleep/resume via wall-clock drift OR Modern Standby S0ix wall jump (>25s on 5s loop)
                    let now_wall = SystemTime::now();
                    let now_mono = Instant::now();
                    let wall_delta = now_wall.duration_since(last_wall).unwrap_or_default();
                    let mono_delta = now_mono.saturating_duration_since(last_mono);
                    last_wall = now_wall;
                    last_mono = now_mono;

                    let resumed_from_sleep = wall_delta > mono_delta + Duration::from_secs(12)
                        || wall_delta > Duration::from_secs(25);
                    let net_up = tokio::task::spawn_blocking(has_active_network)
                        .await
                        .unwrap_or(true);
                    let net_reconnected = !last_net_up && net_up;
                    last_net_up = net_up;

                    if resumed_from_sleep || net_reconnected {
                        warn!(
                            "Recovery triggered (sleep_resume={}, net_reconnected={})",
                            resumed_from_sleep, net_reconnected
                        );
                        // On non-root Linux / macOS, never pop unsolicited password prompts on wake from sleep.
                        #[cfg(target_os = "linux")]
                        let allow_bg_priv = crate::config::is_unix_root();
                        #[cfg(target_os = "macos")]
                        let allow_bg_priv = false;
                        #[cfg(target_os = "windows")]
                        let allow_bg_priv = true;

                        if !allow_bg_priv
                            || APP_SHUTTING_DOWN.load(Ordering::SeqCst)
                            || bg_state.blockcheck.is_running()
                        {
                            let _ = handle_bg.emit("dashboard-dirty", ());
                            continue;
                        }

                        let Ok(lifecycle_guard) = bg_state.lifecycle_lock.try_lock() else {
                            let _ = handle_bg.emit("dashboard-dirty", ());
                            continue;
                        };
                        if APP_SHUTTING_DOWN.load(Ordering::SeqCst)
                            || bg_state.blockcheck.is_running()
                        {
                            let _ = handle_bg.emit("dashboard-dirty", ());
                            continue;
                        }

                        let (service_was_running, manual_was_running) = {
                            let svc = bg_state.service_manager.clone();
                            let pm = bg_state.process_manager.clone();
                            tokio::task::spawn_blocking(move || {
                                let is_svc = svc.is_running();
                                let is_man = pm.is_running_or_orphan(is_svc);
                                (is_svc, is_man)
                            })
                            .await
                            .unwrap_or((false, false))
                        };

                        if !service_was_running && !manual_was_running {
                            // Idle wake/reconnect: release lifecycle_lock immediately so user actions and
                            // Close (X) never wait 3+ seconds, then run DNS health recovery unlocked.
                            drop(lifecycle_guard);
                            if !APP_SHUTTING_DOWN.load(Ordering::SeqCst)
                                && bg_state.dnscrypt_manager.check_and_recover_dns().await
                            {
                                let _ = handle_bg.emit("dns-fallback", ());
                            }
                            let _ = handle_bg.emit("dashboard-dirty", ());
                            continue;
                        }

                        tokio::time::sleep(Duration::from_secs(3)).await;
                        if APP_SHUTTING_DOWN.load(Ordering::SeqCst)
                            || bg_state.blockcheck.is_running()
                        {
                            let _ = handle_bg.emit("dashboard-dirty", ());
                            continue;
                        }
                        if manual_was_running {
                            if let Err(e) = bg_state.process_manager.stop().await {
                                warn!("Sleep/wake recovery stop failed: {}", e);
                            }
                        } else if service_was_running {
                            // On Windows, let restart_if_installed() cleanly stop SCM & wait for Stopped
                            // instead of killing winws2.exe prematurely (which races SCM auto-restart).
                            #[cfg(target_os = "macos")]
                            {
                                tokio::task::spawn_blocking(|| kill_process_tree_by_name("ciadpi"))
                                    .await
                                    .ok();
                            }
                        }
                        if bg_state.dnscrypt_manager.check_and_recover_dns().await {
                            let _ = handle_bg.emit("dns-fallback", ());
                        }
                        if APP_SHUTTING_DOWN.load(Ordering::SeqCst)
                            || bg_state.blockcheck.is_running()
                        {
                            let _ = handle_bg.emit("dashboard-dirty", ());
                            continue;
                        }
                        if service_was_running {
                            bg_state.service_manager.restart_if_installed().await;
                        } else if manual_was_running {
                            let cfg = bg_state.config.load_config();
                            let strategy = bg_state
                                .config
                                .get_preset_strategy_string(&cfg.active_strategy);
                            let app_clone = handle_bg.clone();
                            let _ = bg_state
                                .process_manager
                                .start(strategy, cfg.filter_mode, move || {
                                    let _ = app_clone.emit("zapret-crashed", ());
                                })
                                .await;
                        }
                        let _ = handle_bg.emit("dashboard-dirty", ());
                    }
                }
            });

            Ok(())
        })
        .on_window_event(|window, event| {
            if let WindowEvent::CloseRequested { api, .. } = event {
                if APP_CLEANUP_DONE.load(Ordering::SeqCst) {
                    return;
                }
                // Always prevent immediate close and run teardown off the GUI thread while holding
                // lifecycle_lock so in-flight starts/switches cannot strand processes or macOS proxy.
                api.prevent_close();
                if APP_SHUTTING_DOWN.swap(true, Ordering::SeqCst) {
                    return;
                }
                let state = window.state::<AppState>().inner().clone();
                let win = window.clone();
                tauri::async_runtime::spawn(async move {
                    let _lifecycle_guard = match state.lifecycle_lock.try_lock() {
                        Ok(g) => g,
                        Err(_) => {
                            let _ = win.emit("app-closing", true);
                            state.lifecycle_lock.lock().await
                        }
                    };
                    let bc_running = state.blockcheck.is_running();
                    let (manual_running, lan_active) = {
                        let svc = state.service_manager.clone();
                        let pm = state.process_manager.clone();
                        let lan = state.lan_manager.clone();
                        tokio::task::spawn_blocking(move || {
                            let is_svc = svc.is_running();
                            let man = if bc_running {
                                pm.is_running()
                            } else {
                                pm.is_running_or_orphan(is_svc)
                            };
                            let l = lan.is_active();
                            (man, l)
                        })
                        .await
                        .unwrap_or((false, false))
                    };

                    if manual_running || lan_active || bc_running {
                        let _ = win.emit("app-closing", true);
                        if bc_running {
                            let bc = state.blockcheck.clone();
                            tokio::task::spawn_blocking(move || bc.cancel()).await.ok();
                            for _ in 0..40 {
                                if !state.blockcheck.is_running() {
                                    break;
                                }
                                tokio::time::sleep(Duration::from_millis(100)).await;
                            }
                        }
                        if lan_active {
                            state.lan_manager.stop().await;
                        }
                        let manual_still_running = if bc_running {
                            let svc = state.service_manager.clone();
                            let pm = state.process_manager.clone();
                            let still_bc = state.blockcheck.is_running();
                            tokio::task::spawn_blocking(move || {
                                if still_bc {
                                    pm.is_running()
                                } else {
                                    pm.is_running_or_orphan(svc.is_running())
                                }
                            })
                            .await
                            .unwrap_or(manual_running)
                        } else {
                            manual_running
                        };
                        if manual_still_running {
                            if let Err(err) = state.process_manager.stop().await {
                                warn!("Close teardown aborted because stop failed: {}", err);
                                let _ = win.emit("app-closing", false);
                                let _ = win.emit("close-aborted", err);
                                APP_SHUTTING_DOWN.store(false, Ordering::SeqCst);
                                return;
                            }
                        }
                    }
                    APP_CLEANUP_DONE.store(true, Ordering::SeqCst);
                    let _ = win.destroy();
                });
            }
        })
        .invoke_handler(tauri::generate_handler![
            commands::get_dashboard_state,
            commands::load_config,
            commands::set_language,
            commands::get_presets,
            commands::get_preset_strategy,
            commands::set_active_strategy,
            commands::set_filter_mode,
            commands::save_custom_profile,
            commands::delete_strategy_preset,
            commands::restore_default_presets,
            commands::get_hostlists,
            commands::save_hostlist,
            commands::save_excludelist,
            commands::start_zapret,
            commands::stop_zapret,
            commands::install_service,
            commands::start_service,
            commands::stop_service,
            commands::remove_service,
            commands::install_dnscrypt,
            commands::remove_dnscrypt,
            commands::change_dnscrypt_server,
            commands::test_dns_poisoning,
            commands::set_dns_provider,
            commands::is_npcap_installed,
            commands::has_lan_firewall_rule,
            commands::start_lan_share,
            commands::stop_lan_share,
            commands::start_blockcheck,
            commands::stop_blockcheck,
            commands::read_console_logs,
            commands::clear_console_logs,
            commands::get_log_dir,
            commands::open_log_dir,
            commands::run_deep_cleanup,
            commands::check_updates,
            commands::download_and_install_update,
            commands::get_system_info,
            commands::restart_computer,
        ])
        .build(tauri::generate_context!())
        .expect("error while building ZapretDPI-TR")
        .run(|app_handle, event| match event {
            RunEvent::ExitRequested { api, code, .. } if code.is_none() => {
                // Covers macOS Cmd+Q / Dock Quit which bypass WindowEvent::CloseRequested.
                if APP_CLEANUP_DONE.load(Ordering::SeqCst) {
                    return;
                }
                api.prevent_exit();
                if APP_SHUTTING_DOWN.swap(true, Ordering::SeqCst) {
                    return;
                }
                let state = app_handle.state::<AppState>().inner().clone();
                let handle = app_handle.clone();
                tauri::async_runtime::spawn(async move {
                    let _lifecycle_guard = match state.lifecycle_lock.try_lock() {
                        Ok(g) => g,
                        Err(_) => {
                            let _ = handle.emit("app-closing", true);
                            state.lifecycle_lock.lock().await
                        }
                    };
                    let bc_running = state.blockcheck.is_running();
                    let (manual_running, lan_active) = {
                        let svc = state.service_manager.clone();
                        let pm = state.process_manager.clone();
                        let lan = state.lan_manager.clone();
                        tokio::task::spawn_blocking(move || {
                            let is_svc = svc.is_running();
                            let man = if bc_running {
                                pm.is_running()
                            } else {
                                pm.is_running_or_orphan(is_svc)
                            };
                            let l = lan.is_active();
                            (man, l)
                        })
                        .await
                        .unwrap_or((false, false))
                    };
                    if manual_running || lan_active || bc_running {
                        let _ = handle.emit("app-closing", true);
                        if bc_running {
                            let bc = state.blockcheck.clone();
                            tokio::task::spawn_blocking(move || bc.cancel()).await.ok();
                            for _ in 0..40 {
                                if !state.blockcheck.is_running() {
                                    break;
                                }
                                tokio::time::sleep(Duration::from_millis(100)).await;
                            }
                        }
                        if lan_active {
                            state.lan_manager.stop().await;
                        }
                        let manual_still_running = if bc_running {
                            let svc = state.service_manager.clone();
                            let pm = state.process_manager.clone();
                            let still_bc = state.blockcheck.is_running();
                            tokio::task::spawn_blocking(move || {
                                if still_bc {
                                    pm.is_running()
                                } else {
                                    pm.is_running_or_orphan(svc.is_running())
                                }
                            })
                            .await
                            .unwrap_or(manual_running)
                        } else {
                            manual_running
                        };
                        if manual_still_running {
                            if let Err(err) = state.process_manager.stop().await {
                                warn!("Quit teardown aborted because stop failed: {}", err);
                                let _ = handle.emit("app-closing", false);
                                let _ = handle.emit("close-aborted", err);
                                APP_SHUTTING_DOWN.store(false, Ordering::SeqCst);
                                if handle.get_webview_window("main").is_none() {
                                    APP_CLEANUP_DONE.store(true, Ordering::SeqCst);
                                    handle.exit(0);
                                }
                                return;
                            }
                        }
                    }
                    APP_CLEANUP_DONE.store(true, Ordering::SeqCst);
                    handle.exit(0);
                });
            }
            RunEvent::Exit => {
                // Synchronous last-resort safety net (Dock Quit / SIGTERM); skip if CloseRequested/ExitRequested is already tearing down.
                if !APP_SHUTTING_DOWN.swap(true, Ordering::SeqCst)
                    && !APP_CLEANUP_DONE.swap(true, Ordering::SeqCst)
                {
                    let state = app_handle.state::<AppState>().inner().clone();
                    let is_svc_running = state.service_manager.is_running();
                    let manual_running = state.process_manager.is_running_or_orphan(is_svc_running);
                    let lan_active = state.lan_manager.is_active();
                    let bc_running = state.blockcheck.is_running();
                    if manual_running || lan_active || bc_running {
                        tauri::async_runtime::block_on(async move {
                            if bc_running {
                                state.blockcheck.cancel();
                                for _ in 0..20 {
                                    if !state.blockcheck.is_running() {
                                        break;
                                    }
                                    tokio::time::sleep(Duration::from_millis(100)).await;
                                }
                            }
                            if lan_active {
                                state.lan_manager.stop().await;
                            }
                            let manual_still_running = if bc_running {
                                if state.blockcheck.is_running() {
                                    state.process_manager.is_running()
                                } else {
                                    state
                                        .process_manager
                                        .is_running_or_orphan(state.service_manager.is_running())
                                }
                            } else {
                                manual_running
                            };
                            if manual_still_running {
                                let _ = state.process_manager.stop().await;
                            }
                        });
                    }
                }
            }
            _ => {}
        });
}

static APP_SHUTTING_DOWN: AtomicBool = AtomicBool::new(false);
static APP_CLEANUP_DONE: AtomicBool = AtomicBool::new(false);

fn is_ignored_interface(name: &str) -> bool {
    let l = name.to_ascii_lowercase();
    l == "lo"
        || l == "lo0"
        || l.starts_with("lo:")
        || l.contains("loopback")
        || l.contains("windivert")
        || l.contains("npcap")
        || l.starts_with("awdl")
        || l.starts_with("llw")
        || l.starts_with("anpi")
        || l.starts_with("utun")
        || l.starts_with("bridge")
        || l.starts_with("docker")
        || l.starts_with("veth")
        || l.starts_with("virbr")
}

fn has_active_network() -> bool {
    let Ok(nets) = Networks::new_with_refreshed_list() else {
        return true;
    };
    nets.iter().any(|(name, data)| {
        !is_ignored_interface(&name.to_string_lossy()) && !data.ip_networks().is_empty()
    })
}
