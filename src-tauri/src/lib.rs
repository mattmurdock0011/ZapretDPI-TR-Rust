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

use std::time::{Duration, Instant, SystemTime};

use sysinfo::Networks;
use tauri::{Emitter, Manager};
use tracing::{info, warn};

use crate::blockcheck::BlockcheckRunner;
use crate::commands::AppState;
use crate::config::ConfigService;
use crate::dns::DnsManager;
use crate::dnscrypt::DnscryptManager;
use crate::lan::LanShareManager;
use crate::models::TrafficSnapshot;
use crate::service::WindowsServiceManager;
use crate::zapret::{kill_process_tree_by_name, ZapretProcessManager};

fn init_logging(logs_dir: &std::path::Path) {
    let _ = std::fs::create_dir_all(logs_dir);
    let file_appender = tracing_appender::rolling::daily(logs_dir, "zapret-tr.log");
    let (non_blocking, guard) = tracing_appender::non_blocking(file_appender);
    // Keep the writer guard alive for process lifetime.
    Box::leak(Box::new(guard));

    let _ = tracing_subscriber::fmt()
        .with_writer(non_blocking)
        .with_ansi(false)
        .try_init();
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
            // Initialize logging BEFORE ConfigService syncs binaries so startup diagnostics are always recorded.
            let (_data_dir, logs_dir) = ConfigService::resolve_data_dirs();
            init_logging(&logs_dir);
            info!("ZapretDPI-TR (Rust/Tauri v2, Zapret2 v1.0.9) starting...");

            let res_dir = app.path().resource_dir().ok();
            let config = ConfigService::new(res_dir);

            let process_manager = ZapretProcessManager::new(config.clone());
            let service_manager = WindowsServiceManager::new(config.clone(), process_manager.clone());
            let dns_manager = DnsManager::new(config.clone());
            let dnscrypt_manager = DnscryptManager::new(config.clone(), dns_manager.clone());
            let lan_manager = LanShareManager::new(config.clone());
            let blockcheck = BlockcheckRunner::new(config.clone());

            let state = AppState {
                config,
                process_manager,
                service_manager,
                dns_manager,
                dnscrypt_manager,
                lan_manager,
                blockcheck,
            };

            app.manage(state.clone());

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
                        let lower = name.to_string_lossy().to_ascii_lowercase();
                        if lower.contains("loopback") {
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
                let mut last_net_up = has_active_network();

                loop {
                    tokio::time::sleep(Duration::from_secs(5)).await;

                    // Periodic DNSCrypt health check (internally throttled to 30s)
                    if bg_state.dnscrypt_manager.periodic_health_check().await {
                        let _ = handle_bg.emit("dns-fallback", ());
                        let _ = handle_bg.emit("dashboard-dirty", ());
                    }

                    // Detect sleep/resume via wall-clock vs monotonic drift
                    let now_wall = SystemTime::now();
                    let now_mono = Instant::now();
                    let wall_delta = now_wall.duration_since(last_wall).unwrap_or_default();
                    let mono_delta = now_mono.saturating_duration_since(last_mono);
                    last_wall = now_wall;
                    last_mono = now_mono;

                    let resumed_from_sleep = wall_delta > mono_delta + Duration::from_secs(12);
                    let net_up = has_active_network();
                    let net_reconnected = !last_net_up && net_up;
                    last_net_up = net_up;

                    if resumed_from_sleep || net_reconnected {
                        warn!(
                            "Recovery triggered (sleep_resume={}, net_reconnected={})",
                            resumed_from_sleep, net_reconnected
                        );
                        let manual_was_running = bg_state.process_manager.is_running();
                        let service_was_running = bg_state.service_manager.is_running();

                        tokio::time::sleep(Duration::from_secs(3)).await;
                        if manual_was_running {
                            bg_state.process_manager.stop().await;
                        } else if service_was_running {
                            #[cfg(target_os = "windows")]
                            kill_process_tree_by_name("winws2.exe");
                            #[cfg(target_os = "linux")]
                            kill_process_tree_by_name("nfqws2");
                            #[cfg(target_os = "macos")]
                            kill_process_tree_by_name("ciadpi");
                        }
                        if bg_state.dnscrypt_manager.check_and_recover_dns().await {
                            let _ = handle_bg.emit("dns-fallback", ());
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
            commands::run_deep_cleanup,
            commands::check_updates,
            commands::download_and_install_update,
            commands::get_system_info,
            commands::restart_computer,
        ])
        .run(tauri::generate_context!())
        .expect("error while running ZapretDPI-TR");
}

fn has_active_network() -> bool {
    let Ok(mut nets) = Networks::new_with_refreshed_list() else {
        return true;
    };
    nets.refresh(true);
    nets.iter().any(|(name, _)| {
        let l = name.to_string_lossy().to_ascii_lowercase();
        !l.contains("loopback") && !l.contains("windivert") && !l.contains("npcap")
    })
}
