use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use tauri::{AppHandle, Emitter, State};

static UPDATE_IN_PROGRESS: AtomicBool = AtomicBool::new(false);

use crate::blockcheck::BlockcheckRunner;
use crate::cleanup;
use crate::config::ConfigService;
use crate::dns::DnsManager;
use crate::dnscrypt::DnscryptManager;
use crate::lan::LanShareManager;
use crate::models::{
    AppConfig, ConsoleLogSnapshot, CustomProfile, DashboardState, DnsDiagnosticResult,
    FilterMode, PresetEntry, ScanMode, SystemInfo, UpdateCheckResult,
};
use crate::service::WindowsServiceManager;
use crate::updater;
use crate::zapret::ZapretProcessManager;

#[derive(Clone)]
pub struct AppState {
    pub config: ConfigService,
    pub process_manager: ZapretProcessManager,
    pub service_manager: WindowsServiceManager,
    pub dns_manager: DnsManager,
    pub dnscrypt_manager: DnscryptManager,
    pub lan_manager: LanShareManager,
    pub blockcheck: BlockcheckRunner,
    pub lifecycle_lock: Arc<tokio::sync::Mutex<()>>,
}

#[tauri::command]
pub async fn get_dashboard_state(state: State<'_, AppState>) -> Result<DashboardState, String> {
    let cfg_svc = state.config.clone();
    let svc = state.service_manager.clone();
    let dnscrypt = state.dnscrypt_manager.clone();
    let dns = state.dns_manager.clone();
    let pm = state.process_manager.clone();
    let lan = state.lan_manager.clone();
    let bc_running = state.blockcheck.is_running();

    tokio::task::spawn_blocking(move || {
        let cfg = cfg_svc.load_config();
        let windivert_present = {
            #[cfg(target_os = "windows")]
            {
                cfg_svc
                    .zapret_winws_dir()
                    .join("WinDivert64.sys")
                    .exists()
            }
            #[cfg(not(target_os = "windows"))]
            {
                cfg_svc.winws2_exe_path().exists()
            }
        };

        // Single process snapshot + single SCM status check (eliminates 3× redundant sysinfo scans & 2× SCM opens).
        let proc_snap = crate::zapret::capture_process_snapshot();
        let (is_service_installed, is_service_running) = svc.status();
        let is_dnscrypt_running = dnscrypt.is_installed_and_running_with_sys(proc_snap.as_ref());
        let is_lan_active = lan.is_active_with_sys(proc_snap.as_ref());
        let (dns_summary, dns_is_warning) = dns.get_current_dns_summary(is_dnscrypt_running);
        let is_process_running = if bc_running {
            pm.is_running()
        } else {
            pm.is_running_or_orphan_with_sys(is_service_running, proc_snap.as_ref())
        };

        DashboardState {
            is_process_running,
            is_service_running,
            is_service_installed,
            is_dnscrypt_running,
            is_lan_active,
            dns_summary,
            dns_is_warning,
            windivert_present,
            current_version: updater::current_version(),
            active_strategy: cfg.active_strategy,
            filter_mode: cfg.filter_mode,
            dnscrypt_server: cfg.dnscrypt_server,
            language: cfg.language,
        }
    })
    .await
    .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn load_config(state: State<'_, AppState>) -> Result<AppConfig, String> {
    let cfg = state.config.clone();
    tokio::task::spawn_blocking(move || cfg.load_config())
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn set_language(state: State<'_, AppState>, lang: String) -> Result<(), String> {
    let cfg_svc = state.config.clone();
    tokio::task::spawn_blocking(move || {
        let mut cfg = cfg_svc.load_config();
        cfg.active_strategy = ConfigService::normalize_strategy_for_lang(&cfg.active_strategy, &lang);
        cfg.language = lang;
        cfg_svc.save_config(&cfg)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
pub async fn get_presets(state: State<'_, AppState>) -> Result<Vec<PresetEntry>, String> {
    let cfg = state.config.clone();
    tokio::task::spawn_blocking(move || cfg.get_available_presets())
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn get_preset_strategy(
    state: State<'_, AppState>,
    preset_name: String,
) -> Result<String, String> {
    let cfg = state.config.clone();
    tokio::task::spawn_blocking(move || cfg.get_preset_strategy_string(&preset_name))
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn set_active_strategy(
    app: AppHandle,
    state: State<'_, AppState>,
    preset_name: String,
) -> Result<(), String> {
    let _guard = state.lifecycle_lock.lock().await;
    let mut cfg = state.config.load_config();
    let prev_strategy = cfg.active_strategy.clone();
    cfg.active_strategy = preset_name.clone();
    state.config.save_config(&cfg)?;

    let strategy = state.config.get_preset_strategy_string(&preset_name);
    if let Err(err) = apply_live_if_running(&app, &state, strategy, cfg.filter_mode).await {
        let mut rollback_cfg = state.config.load_config();
        rollback_cfg.active_strategy = prev_strategy;
        let _ = state.config.save_config(&rollback_cfg);
        return Err(err);
    }
    Ok(())
}

#[tauri::command]
pub async fn set_filter_mode(
    app: AppHandle,
    state: State<'_, AppState>,
    mode: FilterMode,
) -> Result<(), String> {
    let _guard = state.lifecycle_lock.lock().await;
    let mut cfg = state.config.load_config();
    let prev_mode = cfg.filter_mode;
    cfg.filter_mode = mode;
    state.config.save_config(&cfg)?;

    let strategy = state.config.get_preset_strategy_string(&cfg.active_strategy);
    if let Err(err) = apply_live_if_running(&app, &state, strategy, mode).await {
        let mut rollback_cfg = state.config.load_config();
        rollback_cfg.filter_mode = prev_mode;
        let _ = state.config.save_config(&rollback_cfg);
        return Err(err);
    }
    Ok(())
}

#[tauri::command]
pub async fn save_custom_profile(
    app: AppHandle,
    state: State<'_, AppState>,
    name: String,
    parameters: String,
    apply_now: bool,
) -> Result<String, String> {
    let _guard = state.lifecycle_lock.lock().await;
    let trimmed_name = name.trim();
    if trimmed_name.is_empty() {
        return Err("EMPTY_NAME".to_string());
    }
    let trimmed_params = parameters.trim().to_string();
    if trimmed_params.is_empty() {
        return Err("EMPTY_PARAMETERS".to_string());
    }
    #[cfg(target_os = "macos")]
    if trimmed_params.contains("--lua-desync") || trimmed_params.contains("--wf-") {
        return Err("MACOS_BYEDPI_SYNTAX_ONLY: macOS uses ByeDPI flags (e.g. -r 1+s -d 1 -a 1), not Zapret2 --lua-desync arguments.".to_string());
    }

    let prev_profiles = state.config.load_custom_profiles();
    let mut profiles = prev_profiles.clone();
    profiles.retain(|p| p.name != trimmed_name);
    profiles.push(CustomProfile {
        name: trimmed_name.to_string(),
        parameters: trimmed_params.clone(),
    });
    state.config.save_custom_profiles(&profiles)?;

    let mut cfg = state.config.load_config();
    let prev_strategy = cfg.active_strategy.clone();
    let prev_strategy_file = state.config.read_strategy_file();
    let key = format!(
        "[{}] {}",
        ConfigService::preset_custom_label(&cfg.language),
        trimmed_name
    );
    cfg.active_strategy = key.clone();
    state.config.save_config(&cfg)?;
    state.config.save_strategy_file(&trimmed_params)?;

    let apply_res: Result<(), String> = if apply_now {
        if state.blockcheck.is_running() {
            Err("BLOCKCHECK_RUNNING: Stop Blockcheck analysis before starting Zapret.".to_string())
        } else if state.service_manager.is_installed() {
            // Validate preflight BEFORE tearing down a working manual engine.
            match state
                .process_manager
                .validate_preflight(&trimmed_params, cfg.filter_mode)
                .await
            {
                Err(err) => Err(err),
                Ok(()) => {
                    // On Linux, install_and_start stops manual nfqws2 inside its single pkexec script
                    // strictly AFTER staged `--intercept=0` Lua preflight passes (zero double prompts).
                    #[cfg(not(target_os = "linux"))]
                    let stop_res = {
                        let svc_running = state.service_manager.is_running();
                        if state.process_manager.is_running_or_orphan(svc_running) {
                            state.process_manager.stop().await
                        } else {
                            Ok(())
                        }
                    };
                    #[cfg(target_os = "linux")]
                    let stop_res: Result<(), String> = Ok(());
                    match stop_res {
                        Ok(()) => state
                            .service_manager
                            .install_and_start(trimmed_params, cfg.filter_mode)
                            .await
                            .map(|_| ()),
                        Err(err) => Err(err),
                    }
                }
            }
        } else {
            let app_clone = app.clone();
            state
                .process_manager
                .start(trimmed_params, cfg.filter_mode, move || {
                    let _ = app_clone.emit("zapret-crashed", ());
                })
                .await
                .map(|_| ())
        }
    } else {
        apply_live_if_running(&app, &state, trimmed_params, cfg.filter_mode).await
    };

    if let Err(err) = apply_res {
        let _ = state.config.save_custom_profiles(&prev_profiles);
        let mut rollback_cfg = state.config.load_config();
        rollback_cfg.active_strategy = prev_strategy;
        let _ = state.config.save_config(&rollback_cfg);
        if !prev_strategy_file.is_empty() {
            let _ = state.config.save_strategy_file(&prev_strategy_file);
        }
        return Err(err);
    }

    Ok(key)
}

#[tauri::command]
pub async fn delete_strategy_preset(state: State<'_, AppState>, preset_name: String) -> Result<(), String> {
    let _guard = state.lifecycle_lock.lock().await;
    let mut cfg = state.config.load_config();
    if preset_name == cfg.active_strategy {
        return Err("CANNOT_DELETE_ACTIVE".to_string());
    }

    if let Some(after_open) = preset_name.strip_prefix('[') {
        if let Some((_, profile_name)) = after_open.split_once("] ") {
            let mut profiles = state.config.load_custom_profiles();
            let before = profiles.len();
            profiles.retain(|p| p.name != profile_name);
            if profiles.len() != before {
                return state.config.save_custom_profiles(&profiles);
            }
        }
    }

    if !cfg.deleted_presets.contains(&preset_name) {
        cfg.deleted_presets.push(preset_name);
        state.config.save_config(&cfg)?;
    }
    Ok(())
}

#[tauri::command]
pub async fn restore_default_presets(state: State<'_, AppState>) -> Result<(), String> {
    let _guard = state.lifecycle_lock.lock().await;
    let mut cfg = state.config.load_config();
    cfg.deleted_presets.clear();
    state.config.save_config(&cfg)
}

#[tauri::command]
pub async fn get_hostlists(state: State<'_, AppState>) -> Result<(String, String), String> {
    let cfg = state.config.clone();
    tokio::task::spawn_blocking(move || (cfg.read_hostlist(), cfg.read_excludelist()))
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn save_hostlist(
    app: AppHandle,
    state: State<'_, AppState>,
    content: String,
) -> Result<(), String> {
    let _guard = state.lifecycle_lock.lock().await;
    state.config.save_hostlist(&content)?;
    let cfg = state.config.load_config();
    if cfg.filter_mode == FilterMode::Manual {
        let strategy = state.config.get_preset_strategy_string(&cfg.active_strategy);
        apply_live_if_running(&app, &state, strategy, cfg.filter_mode).await?;
    }
    Ok(())
}

#[tauri::command]
pub async fn save_excludelist(
    app: AppHandle,
    state: State<'_, AppState>,
    content: String,
) -> Result<(), String> {
    let _guard = state.lifecycle_lock.lock().await;
    state.config.save_excludelist(&content)?;
    let cfg = state.config.load_config();
    let strategy = state.config.get_preset_strategy_string(&cfg.active_strategy);
    apply_live_if_running(&app, &state, strategy, cfg.filter_mode).await?;
    Ok(())
}

#[tauri::command]
pub async fn start_zapret(app: AppHandle, state: State<'_, AppState>) -> Result<bool, String> {
    let _guard = state.lifecycle_lock.lock().await;
    if state.blockcheck.is_running() {
        return Err("BLOCKCHECK_RUNNING: Stop Blockcheck analysis before starting Zapret.".to_string());
    }
    let cfg = state.config.load_config();
    let strategy = state.config.get_preset_strategy_string(&cfg.active_strategy);
    let app_clone = app.clone();
    state
        .process_manager
        .start(strategy, cfg.filter_mode, move || {
            let _ = app_clone.emit("zapret-crashed", ());
        })
        .await
}

#[tauri::command]
pub async fn stop_zapret(state: State<'_, AppState>) -> Result<(), String> {
    let _guard = state.lifecycle_lock.lock().await;
    state.process_manager.stop().await
}

#[tauri::command]
pub async fn install_service(state: State<'_, AppState>) -> Result<bool, String> {
    let _guard = state.lifecycle_lock.lock().await;
    if state.blockcheck.is_running() {
        return Err("BLOCKCHECK_RUNNING: Stop Blockcheck analysis before installing service.".to_string());
    }
    let cfg = state.config.load_config();
    let strategy = state.config.get_preset_strategy_string(&cfg.active_strategy);
    // Validate preflight BEFORE tearing down a working manual DPI session.
    // On Linux, install_and_start tears down any manual nfqws2 inside its single pkexec script
    // strictly AFTER staged `--intercept=0` Lua preflight passes.
    state
        .process_manager
        .validate_preflight(&strategy, cfg.filter_mode)
        .await?;
    #[cfg(not(target_os = "linux"))]
    {
        let svc_running = state.service_manager.is_running();
        if state.process_manager.is_running_or_orphan(svc_running) {
            state.process_manager.stop().await?;
        }
    }
    state
        .service_manager
        .install_and_start(strategy, cfg.filter_mode)
        .await
}

#[tauri::command]
pub async fn start_service(state: State<'_, AppState>) -> Result<bool, String> {
    let _guard = state.lifecycle_lock.lock().await;
    if state.blockcheck.is_running() {
        return Err("BLOCKCHECK_RUNNING: Stop Blockcheck analysis before starting service.".to_string());
    }
    let cfg = state.config.load_config();
    let strategy = state.config.get_preset_strategy_string(&cfg.active_strategy);
    // Validate preflight BEFORE tearing down a working manual DPI session.
    // On Linux, start_existing tears down any manual nfqws2 inside its single pkexec script.
    state
        .process_manager
        .validate_preflight(&strategy, cfg.filter_mode)
        .await?;
    #[cfg(not(target_os = "linux"))]
    {
        let svc_running = state.service_manager.is_running();
        if state.process_manager.is_running_or_orphan(svc_running) {
            state.process_manager.stop().await?;
        }
    }
    state
        .service_manager
        .start_existing(strategy, cfg.filter_mode)
        .await
}

#[tauri::command]
pub async fn stop_service(state: State<'_, AppState>) -> Result<(), String> {
    let _guard = state.lifecycle_lock.lock().await;
    state.service_manager.stop_existing().await
}

#[tauri::command]
pub async fn remove_service(state: State<'_, AppState>) -> Result<(), String> {
    let _guard = state.lifecycle_lock.lock().await;
    state.service_manager.remove().await
}

#[tauri::command]
pub async fn install_dnscrypt(state: State<'_, AppState>) -> Result<bool, String> {
    state.dnscrypt_manager.install_and_start().await
}

#[tauri::command]
pub async fn remove_dnscrypt(state: State<'_, AppState>) -> Result<bool, String> {
    state.dnscrypt_manager.stop_and_uninstall().await
}

#[tauri::command]
pub async fn change_dnscrypt_server(state: State<'_, AppState>, server: String) -> Result<(), String> {
    state.dnscrypt_manager.change_server(server).await
}

#[tauri::command]
pub async fn test_dns_poisoning(state: State<'_, AppState>) -> Result<DnsDiagnosticResult, String> {
    Ok(state.dns_manager.run_live_diagnostic().await)
}

#[tauri::command]
pub async fn set_dns_provider(state: State<'_, AppState>, provider: String) -> Result<String, String> {
    let op_guard = state.dnscrypt_manager.lock_op().await;
    let dc_running = state.dnscrypt_manager.is_installed_and_running();
    match provider.as_str() {
        "google" => {
            if dc_running {
                state
                    .dnscrypt_manager
                    .change_server_locked(&op_guard, "Google".to_string())
                    .await?;
                return Ok("dnscrypt_switched".to_string());
            }
            state.dns_manager.set_google_dns().await?;
        }
        "cloudflare" => {
            if dc_running {
                state
                    .dnscrypt_manager
                    .change_server_locked(&op_guard, "Cloudflare".to_string())
                    .await?;
                return Ok("dnscrypt_switched".to_string());
            }
            state.dns_manager.set_cloudflare_dns().await?;
        }
        "adguard" => {
            if dc_running {
                state
                    .dnscrypt_manager
                    .change_server_locked(&op_guard, "AdGuard-DNSCrypt".to_string())
                    .await?;
                return Ok("dnscrypt_switched".to_string());
            }
            state.dns_manager.set_adguard_dns().await?;
        }
        "quad9" => {
            if dc_running {
                state
                    .dnscrypt_manager
                    .change_server_locked(&op_guard, "Quad9".to_string())
                    .await?;
                return Ok("dnscrypt_switched".to_string());
            }
            state.dns_manager.set_quad9_dns().await?;
        }
        "dhcp" => {
            state.dns_manager.reset_to_dhcp().await?;
        }
        _ => return Err("Unknown DNS provider".to_string()),
    }
    Ok("ok".to_string())
}

#[tauri::command]
pub async fn is_npcap_installed(state: State<'_, AppState>) -> Result<bool, String> {
    let lan = state.lan_manager.clone();
    tokio::task::spawn_blocking(move || lan.is_npcap_installed())
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn has_lan_firewall_rule(state: State<'_, AppState>) -> Result<bool, String> {
    Ok(state.lan_manager.has_firewall_rule().await)
}

#[tauri::command]
pub async fn start_lan_share(state: State<'_, AppState>) -> Result<bool, String> {
    state.lan_manager.start().await
}

#[tauri::command]
pub async fn stop_lan_share(state: State<'_, AppState>) -> Result<(), String> {
    state.lan_manager.stop().await;
    Ok(())
}

#[tauri::command]
pub async fn start_blockcheck(
    app: AppHandle,
    state: State<'_, AppState>,
    mode: ScanMode,
    target_domain: String,
) -> Result<Vec<String>, String> {
    let bc_guard = {
        let _guard = state.lifecycle_lock.lock().await;
        let bc_guard = state.blockcheck.try_begin_run()?;
        let svc_running = state.service_manager.is_running();
        if svc_running {
            // Stop (never delete!) the user's installed system service while Blockcheck runs.
            state.service_manager.stop_existing().await?;
        } else if state.process_manager.is_running_or_orphan(false) {
            state.process_manager.stop().await?;
        }
        bc_guard
    };
    let _ = app.emit("dashboard-dirty", ());

    let app_clone = app.clone();
    state
        .blockcheck
        .run_with_guard(bc_guard, mode, target_domain, move |ev| {
            let _ = app_clone.emit("blockcheck-event", ev);
        })
        .await
}

#[tauri::command]
pub async fn stop_blockcheck(state: State<'_, AppState>) -> Result<(), String> {
    let bc = state.blockcheck.clone();
    tokio::task::spawn_blocking(move || bc.cancel())
        .await
        .map_err(|e| e.to_string())
}

fn read_tail_bytes(path: &std::path::Path, max_bytes: u64) -> Option<(String, u64)> {
    let mut file = File::open(path).ok()?;
    let len = file.metadata().ok()?.len();
    if len == 0 {
        return None;
    }
    let offset = len.saturating_sub(max_bytes);
    if offset > 0 {
        let _ = file.seek(SeekFrom::Start(offset));
    }
    let mut buf = Vec::new();
    let _ = file.read_to_end(&mut buf);
    let mut content = String::from_utf8_lossy(&buf).to_string();
    if offset > 0 {
        content = format!("[...]\n{content}");
    }
    Some((content, len))
}

#[tauri::command]
pub async fn read_console_logs(state: State<'_, AppState>) -> Result<ConsoleLogSnapshot, String> {
    let cfg = state.config.clone();
    tokio::task::spawn_blocking(move || {
        #[allow(unused_mut)]
        let mut engine_candidates = vec![
            cfg.crash_log_path(),
            cfg.zapret_winws_dir().join("zapret-service.out.log"),
            cfg.zapret_winws_dir().join("zapret-service.err.log"),
        ];
        #[cfg(target_os = "linux")]
        engine_candidates.insert(0, PathBuf::from(crate::zapret::LINUX_ROOT_LOG_PATH));

        let pick_latest = |paths: Vec<PathBuf>| -> Option<PathBuf> {
            let mut latest: Option<(PathBuf, std::time::SystemTime)> = None;
            for path in paths {
                if let Ok(meta) = fs::metadata(&path) {
                    if meta.len() == 0 {
                        continue;
                    }
                    if let Ok(mod_t) = meta.modified() {
                        if latest.as_ref().map(|(_, t)| mod_t > *t).unwrap_or(true) {
                            latest = Some((path, mod_t));
                        }
                    }
                }
            }
            latest.map(|(p, _)| p)
        };

        let mut app_candidates = Vec::new();
        if let Ok(entries) = fs::read_dir(&cfg.logs_dir) {
            for entry in entries.flatten() {
                let p = entry.path();
                if p.is_file() {
                    app_candidates.push(p);
                }
            }
        }

        let engine_file = pick_latest(engine_candidates);
        let app_file = pick_latest(app_candidates);

        let mut sections = Vec::new();
        let mut total_size = 0u64;
        let mut primary_path = String::new();

        if let Some(ref ef) = engine_file {
            if let Some((txt, sz)) = read_tail_bytes(ef, 25_000) {
                primary_path = ef.display().to_string();
                total_size = total_size.saturating_add(sz);
                sections.push(format!("=== DPI Engine ({}) ===\n{}", ef.display(), txt.trim_end()));
            }
        }
        if let Some(ref af) = app_file {
            if let Some((txt, sz)) = read_tail_bytes(af, 25_000) {
                if primary_path.is_empty() {
                    primary_path = af.display().to_string();
                }
                total_size = total_size.saturating_add(sz);
                sections.push(format!("=== ZapretDPI-TR ({}) ===\n{}", af.display(), txt.trim_end()));
            }
        }

        ConsoleLogSnapshot {
            content: sections.join("\n\n"),
            file_path: primary_path,
            file_size: total_size,
        }
    })
    .await
    .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn clear_console_logs(state: State<'_, AppState>) -> Result<(), String> {
    let mut local_paths = vec![
        state.config.crash_log_path(),
        state.config.zapret_winws_dir().join("zapret-service.out.log"),
        state.config.zapret_winws_dir().join("zapret-service.err.log"),
    ];

    if let Ok(entries) = fs::read_dir(&state.config.logs_dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if let Ok(meta) = fs::symlink_metadata(&p) {
                if !meta.file_type().is_symlink() && meta.is_file() {
                    local_paths.push(p);
                }
            }
        }
    }

    tokio::task::spawn_blocking(move || {
        for path in local_paths {
            if let Ok(meta) = fs::symlink_metadata(&path) {
                if meta.file_type().is_symlink() || !meta.is_file() || meta.len() == 0 {
                    continue;
                }
                let _ = fs::write(&path, "");
            }
        }

        // Only ever escalate truncation for the hardcoded root-owned Linux nfqws2 log path (never user-dir entries).
        #[cfg(target_os = "linux")]
        {
            let root_log = PathBuf::from(crate::zapret::LINUX_ROOT_LOG_PATH);
            if let Ok(meta) = fs::symlink_metadata(&root_log) {
                if !meta.file_type().is_symlink() && meta.is_file() && meta.len() > 0 {
                    if let Err(e) = fs::write(&root_log, "") {
                        if e.kind() == std::io::ErrorKind::PermissionDenied {
                            let cmd = format!(
                                "if [ -f {p} ] && [ ! -L {p} ]; then : > {p}; fi",
                                p = crate::zapret::shell_quote_posix(crate::zapret::LINUX_ROOT_LOG_PATH)
                            );
                            crate::zapret::run_linux_privileged(&cmd)?;
                        }
                    }
                }
            }
        }
        Ok::<(), String>(())
    })
    .await
    .map_err(|e| e.to_string())??;
    Ok(())
}

#[tauri::command]
pub fn get_log_dir(state: State<'_, AppState>) -> String {
    state.config.user_data_dir.display().to_string()
}

#[tauri::command]
pub async fn open_log_dir(app: AppHandle, state: State<'_, AppState>) -> Result<(), String> {
    use tauri_plugin_opener::OpenerExt;
    let dir = state.config.user_data_dir.display().to_string();
    tokio::task::spawn_blocking(move || {
        app.opener()
            .open_path(dir, None::<&str>)
            .map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
pub async fn run_deep_cleanup(state: State<'_, AppState>) -> Result<(), String> {
    let _guard = state.lifecycle_lock.lock().await;
    let _dns_guard = state.dnscrypt_manager.lock_op().await;
    // Cancel any active Blockcheck and wait up to 4s for it to exit before Deep Cleanup so
    // blockcheck2.sh cannot recreate iptables/winws2 rules after cleanup finishes.
    if state.blockcheck.is_running() {
        let bc = state.blockcheck.clone();
        tokio::task::spawn_blocking(move || bc.cancel()).await.ok();
        for _ in 0..40 {
            if !state.blockcheck.is_running() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    } else {
        let bc = state.blockcheck.clone();
        tokio::task::spawn_blocking(move || bc.cancel()).await.ok();
    }
    state.lan_manager.stop().await;
    // Suppress crash watcher alerts BEFORE stopping/killing engine processes during Deep Cleanup,
    // and only clear tracked handles AFTER privileged cleanup succeeds (preserves macOS ciadpi if auth is cancelled).
    state.process_manager.set_suppress_crash_alerts(true);
    let res = cleanup::deep_cleanup().await;
    if let Err(err) = res {
        state.process_manager.set_suppress_crash_alerts(false);
        return Err(err);
    }
    state.process_manager.clear_memory_handles();
    state.dnscrypt_manager.clear_memory_handles();
    state.lan_manager.clear_memory_handles();
    Ok(())
}

#[tauri::command]
pub async fn check_updates() -> Result<UpdateCheckResult, String> {
    updater::check_for_updates().await
}

#[tauri::command]
pub async fn download_and_install_update(
    app: AppHandle,
    state: State<'_, AppState>,
    download_url: String,
    asset_name: String,
    expected_sha256: Option<String>,
) -> Result<bool, String> {
    if UPDATE_IN_PROGRESS.swap(true, Ordering::SeqCst) {
        return Err("UPDATE_ALREADY_RUNNING".to_string());
    }

    let update_dir = state.config.user_data_dir.join("updates");
    let app_for_progress = app.clone();
    let res = updater::download_and_launch_installer(
        &update_dir,
        &download_url,
        &asset_name,
        expected_sha256.as_deref(),
        move |progress| {
            let _ = app_for_progress.emit("update-progress", progress);
        },
    )
    .await;

    let should_auto_exit = match res {
        Ok(flag) => flag,
        Err(err) => {
            UPDATE_IN_PROGRESS.store(false, Ordering::SeqCst);
            return Err(err);
        }
    };

    if should_auto_exit {
        // On Windows NSIS auto-update, hold lifecycle_lock while stopping manual processes/LAN
        // so concurrent start/recovery operations cannot race teardown before relaunch.
        let _lifecycle_guard = state.lifecycle_lock.lock().await;
        let bc = state.blockcheck.clone();
        tokio::task::spawn_blocking(move || bc.cancel()).await.ok();
        state.lan_manager.stop().await;
        if state.process_manager.is_running_or_orphan(state.service_manager.is_running()) {
            let _ = state.process_manager.stop().await;
        }
        let app_to_exit = app.clone();
        tauri::async_runtime::spawn(async move {
            tokio::time::sleep(Duration::from_millis(350)).await;
            app_to_exit.exit(0);
        });
    } else {
        // On Linux & macOS the package/DMG was opened for the user; keep the app running & proxy intact.
        UPDATE_IN_PROGRESS.store(false, Ordering::SeqCst);
    }
    Ok(should_auto_exit)
}

#[tauri::command]
pub async fn get_system_info(state: State<'_, AppState>) -> Result<SystemInfo, String> {
    let cfg = state.config.clone();
    tokio::task::spawn_blocking(move || {
        let (runtime_label, core_label) = if cfg!(target_os = "macos") {
            ("Rust / Tauri v2 (WKWebView)", "ByeDPI v0.17.3 (SOCKS5)")
        } else if cfg!(target_os = "linux") {
            ("Rust / Tauri v2 (WebKitGTK)", "Zapret2 v1.0.9 (nfqws2 / LUA)")
        } else {
            ("Rust / Tauri v2 (WebView2)", "Zapret2 v1.0.9 (LUA)")
        };

        SystemInfo {
            version: updater::current_version(),
            platform: std::env::consts::OS.to_string(),
            arch: std::env::consts::ARCH.to_string(),
            runtime: runtime_label.to_string(),
            core: core_label.to_string(),
            config_dir: cfg.config_dir.display().to_string(),
            data_dir: cfg.user_data_dir.display().to_string(),
            bin_ready: cfg.winws2_exe_path().exists(),
            cygwin_ready: cfg.cygwin_bash_path().exists(),
        }
    })
    .await
    .map_err(|e| e.to_string())
}

#[tauri::command]
pub fn restart_computer() {
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        let mut cmd = std::process::Command::new("shutdown.exe");
        cmd.args(["/r", "/t", "0"])
            .creation_flags(crate::zapret::CREATE_NO_WINDOW);
        let _ = cmd.spawn();
    }
    #[cfg(target_os = "linux")]
    {
        let _ = std::process::Command::new("systemctl")
            .arg("reboot")
            .spawn();
    }
    #[cfg(target_os = "macos")]
    {
        let _ = std::process::Command::new("osascript")
            .args(["-e", "tell application \"System Events\" to restart"])
            .spawn();
    }
}

async fn apply_live_if_running(
    app: &AppHandle,
    state: &AppState,
    strategy: String,
    mode: FilterMode,
) -> Result<(), String> {
    // Do not start/restart the DPI engine while Blockcheck owns it with temporary probe processes.
    if state.blockcheck.is_running() {
        return Ok(());
    }
    let svc_installed = state.service_manager.is_installed();
    let svc_running = svc_installed && state.service_manager.is_running();

    if svc_running {
        state
            .service_manager
            .update_config_if_installed(strategy, mode)
            .await?;
        let _ = app.emit("dashboard-dirty", ());
        return Ok(());
    }

    if state.process_manager.is_running_or_orphan(false) {
        // start() atomically replaces any running manual process on Windows/Linux/macOS (single prompt on Linux, zero on macOS).
        let app_clone = app.clone();
        state
            .process_manager
            .start(strategy.clone(), mode, move || {
                let _ = app_clone.emit("zapret-crashed", ());
            })
            .await?;
        let _ = app.emit("dashboard-dirty", ());
        return Ok(());
    }

    if svc_installed {
        state
            .service_manager
            .update_config_if_installed(strategy, mode)
            .await?;
        let _ = app.emit("dashboard-dirty", ());
    }
    Ok(())
}
