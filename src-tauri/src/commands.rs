use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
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
}

#[tauri::command]
pub async fn get_dashboard_state(state: State<'_, AppState>) -> Result<DashboardState, String> {
    let cfg = state.config.load_config();
    let svc = state.service_manager.clone();
    let dnscrypt = state.dnscrypt_manager.clone();
    let dns = state.dns_manager.clone();
    let is_lan_active = state.lan_manager.is_active();
    let windivert_present = {
        #[cfg(target_os = "windows")]
        {
            state
                .config
                .zapret_winws_dir()
                .join("WinDivert64.sys")
                .exists()
        }
        #[cfg(not(target_os = "windows"))]
        {
            state.config.winws2_exe_path().exists()
        }
    };

    let (is_service_installed, is_service_running, is_dnscrypt_running, dns_summary, dns_is_warning) =
        tokio::task::spawn_blocking(move || {
            let inst = svc.is_installed();
            let run = svc.is_running();
            let dc = dnscrypt.is_installed_and_running();
            let (summary, warn) = dns.get_current_dns_summary(dc);
            (inst, run, dc, summary, warn)
        })
        .await
        .map_err(|e| e.to_string())?;

    let is_process_running = state
        .process_manager
        .is_running_or_orphan(is_service_running);

    Ok(DashboardState {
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
    })
}

#[tauri::command]
pub fn load_config(state: State<'_, AppState>) -> AppConfig {
    state.config.load_config()
}

#[tauri::command]
pub fn set_language(state: State<'_, AppState>, lang: String) -> Result<(), String> {
    let mut cfg = state.config.load_config();
    cfg.active_strategy = ConfigService::normalize_strategy_for_lang(&cfg.active_strategy, &lang);
    cfg.language = lang;
    state.config.save_config(&cfg)
}

#[tauri::command]
pub fn get_presets(state: State<'_, AppState>) -> Vec<PresetEntry> {
    state.config.get_available_presets()
}

#[tauri::command]
pub fn get_preset_strategy(state: State<'_, AppState>, preset_name: String) -> String {
    state.config.get_preset_strategy_string(&preset_name)
}

#[tauri::command]
pub async fn set_active_strategy(
    app: AppHandle,
    state: State<'_, AppState>,
    preset_name: String,
) -> Result<(), String> {
    let mut cfg = state.config.load_config();
    cfg.active_strategy = preset_name.clone();
    state.config.save_config(&cfg)?;

    let strategy = state.config.get_preset_strategy_string(&preset_name);
    apply_live_if_running(&app, &state, strategy, cfg.filter_mode).await?;
    Ok(())
}

#[tauri::command]
pub async fn set_filter_mode(
    app: AppHandle,
    state: State<'_, AppState>,
    mode: FilterMode,
) -> Result<(), String> {
    let mut cfg = state.config.load_config();
    cfg.filter_mode = mode;
    state.config.save_config(&cfg)?;

    let strategy = state.config.get_preset_strategy_string(&cfg.active_strategy);
    apply_live_if_running(&app, &state, strategy, mode).await?;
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
    let trimmed_name = name.trim();
    if trimmed_name.is_empty() {
        return Err("EMPTY_NAME".to_string());
    }

    let mut profiles = state.config.load_custom_profiles();
    profiles.retain(|p| p.name != trimmed_name);
    profiles.push(CustomProfile {
        name: trimmed_name.to_string(),
        parameters: parameters.clone(),
    });
    state.config.save_custom_profiles(&profiles)?;

    let mut cfg = state.config.load_config();
    let key = format!(
        "[{}] {}",
        ConfigService::preset_custom_label(&cfg.language),
        trimmed_name
    );
    cfg.active_strategy = key.clone();
    state.config.save_config(&cfg)?;
    state.config.save_strategy_file(&parameters)?;

    if apply_now {
        if state.service_manager.is_running() {
            state
                .service_manager
                .install_and_start(parameters, cfg.filter_mode)
                .await?;
        } else {
            if state.process_manager.is_running_or_orphan(false) {
                state.process_manager.stop().await;
            }
            let app_clone = app.clone();
            state
                .process_manager
                .start(parameters, cfg.filter_mode, move || {
                    let _ = app_clone.emit("zapret-crashed", ());
                })
                .await?;
        }
    } else {
        apply_live_if_running(&app, &state, parameters, cfg.filter_mode).await?;
    }

    Ok(key)
}

#[tauri::command]
pub fn delete_strategy_preset(state: State<'_, AppState>, preset_name: String) -> Result<(), String> {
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
pub fn restore_default_presets(state: State<'_, AppState>) -> Result<(), String> {
    let mut cfg = state.config.load_config();
    cfg.deleted_presets.clear();
    state.config.save_config(&cfg)
}

#[tauri::command]
pub fn get_hostlists(state: State<'_, AppState>) -> (String, String) {
    (state.config.read_hostlist(), state.config.read_excludelist())
}

#[tauri::command]
pub fn save_hostlist(state: State<'_, AppState>, content: String) -> Result<(), String> {
    state.config.save_hostlist(&content)
}

#[tauri::command]
pub fn save_excludelist(state: State<'_, AppState>, content: String) -> Result<(), String> {
    state.config.save_excludelist(&content)
}

#[tauri::command]
pub async fn start_zapret(app: AppHandle, state: State<'_, AppState>) -> Result<bool, String> {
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
    state.process_manager.stop().await;
    Ok(())
}

#[tauri::command]
pub async fn install_service(state: State<'_, AppState>) -> Result<bool, String> {
    if state.process_manager.is_running() {
        state.process_manager.stop().await;
    }
    let cfg = state.config.load_config();
    let strategy = state.config.get_preset_strategy_string(&cfg.active_strategy);
    state
        .service_manager
        .install_and_start(strategy, cfg.filter_mode)
        .await
}

#[tauri::command]
pub async fn start_service(state: State<'_, AppState>) -> Result<bool, String> {
    if state.process_manager.is_running() {
        state.process_manager.stop().await;
    }
    let cfg = state.config.load_config();
    let strategy = state.config.get_preset_strategy_string(&cfg.active_strategy);
    state
        .service_manager
        .start_existing(strategy, cfg.filter_mode)
        .await
}

#[tauri::command]
pub async fn stop_service(state: State<'_, AppState>) -> Result<(), String> {
    state.service_manager.stop_existing().await
}

#[tauri::command]
pub async fn remove_service(state: State<'_, AppState>) -> Result<(), String> {
    state.service_manager.remove().await;
    Ok(())
}

#[tauri::command]
pub async fn install_dnscrypt(state: State<'_, AppState>) -> Result<bool, String> {
    state.dnscrypt_manager.install_and_start().await
}

#[tauri::command]
pub async fn remove_dnscrypt(state: State<'_, AppState>) -> Result<bool, String> {
    Ok(state.dnscrypt_manager.stop_and_uninstall().await)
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
    let dc_running = state.dnscrypt_manager.is_installed_and_running();
    match provider.as_str() {
        "google" => {
            if dc_running {
                state.dnscrypt_manager.change_server("Google".to_string()).await?;
                return Ok("dnscrypt_switched".to_string());
            }
            state.dns_manager.set_google_dns().await;
        }
        "cloudflare" => {
            if dc_running {
                state.dnscrypt_manager.change_server("Cloudflare".to_string()).await?;
                return Ok("dnscrypt_switched".to_string());
            }
            state.dns_manager.set_cloudflare_dns().await;
        }
        "adguard" => {
            if dc_running {
                state
                    .dnscrypt_manager
                    .change_server("AdGuard-DNSCrypt".to_string())
                    .await?;
                return Ok("dnscrypt_switched".to_string());
            }
            state.dns_manager.set_adguard_dns().await;
        }
        "quad9" => {
            if dc_running {
                state.dnscrypt_manager.change_server("Quad9".to_string()).await?;
                return Ok("dnscrypt_switched".to_string());
            }
            state.dns_manager.set_quad9_dns().await;
        }
        "dhcp" => {
            state.dns_manager.reset_to_dhcp().await;
        }
        _ => return Err("Unknown DNS provider".to_string()),
    }
    Ok("ok".to_string())
}

#[tauri::command]
pub fn is_npcap_installed(state: State<'_, AppState>) -> bool {
    state.lan_manager.is_npcap_installed()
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
    if state.blockcheck.is_running() {
        return Err("ALREADY_RUNNING".to_string());
    }
    state.process_manager.stop().await;
    state.service_manager.remove().await;
    let _ = app.emit("dashboard-dirty", ());

    let app_clone = app.clone();
    state
        .blockcheck
        .run(mode, target_domain, move |ev| {
            let _ = app_clone.emit("blockcheck-event", ev);
        })
        .await
}

#[tauri::command]
pub fn stop_blockcheck(state: State<'_, AppState>) {
    state.blockcheck.cancel();
}

#[tauri::command]
pub fn read_console_logs(state: State<'_, AppState>) -> ConsoleLogSnapshot {
    let mut candidates = vec![
        state.config.crash_log_path(),
        state.config.zapret_winws_dir().join("zapret-service.out.log"),
        state.config.zapret_winws_dir().join("zapret-service.err.log"),
    ];

    if let Ok(entries) = fs::read_dir(&state.config.logs_dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_file() {
                candidates.push(p);
            }
        }
    }

    let mut latest: Option<(PathBuf, std::time::SystemTime)> = None;
    for path in candidates {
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

    let Some((path, _)) = latest else {
        return ConsoleLogSnapshot {
            content: String::new(),
            file_path: String::new(),
            file_size: 0,
        };
    };

    let Ok(mut file) = File::open(&path) else {
        return ConsoleLogSnapshot {
            content: String::new(),
            file_path: path.display().to_string(),
            file_size: 0,
        };
    };

    let len = file.metadata().map(|m| m.len()).unwrap_or(0);
    let offset = len.saturating_sub(50_000);
    if offset > 0 {
        let _ = file.seek(SeekFrom::Start(offset));
    }

    let mut buf = Vec::new();
    let _ = file.read_to_end(&mut buf);
    let mut content = String::from_utf8_lossy(&buf).to_string();
    if offset > 0 {
        content = format!("[...]\n{content}");
    }

    ConsoleLogSnapshot {
        content,
        file_path: path.display().to_string(),
        file_size: len,
    }
}

#[tauri::command]
pub fn clear_console_logs(state: State<'_, AppState>) {
    let mut paths = vec![
        state.config.crash_log_path(),
        state.config.zapret_winws_dir().join("zapret-service.out.log"),
        state.config.zapret_winws_dir().join("zapret-service.err.log"),
    ];
    if let Ok(entries) = fs::read_dir(&state.config.logs_dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_file() {
                paths.push(p);
            }
        }
    }

    #[cfg(target_os = "linux")]
    let mut denied: Vec<PathBuf> = Vec::new();

    for path in paths {
        if path.exists() {
            if let Err(_e) = fs::write(&path, "") {
                #[cfg(target_os = "linux")]
                if _e.kind() == std::io::ErrorKind::PermissionDenied {
                    denied.push(path);
                }
            }
        }
    }

    #[cfg(target_os = "linux")]
    if !denied.is_empty() {
        let cmds: Vec<String> = denied
            .iter()
            .map(|p| format!(": > {}", crate::zapret::shell_quote_posix(&p.display().to_string())))
            .collect();
        let _ = crate::zapret::run_linux_privileged(&cmds.join("; "));
    }
}

#[tauri::command]
pub fn get_log_dir(state: State<'_, AppState>) -> String {
    state.config.user_data_dir.display().to_string()
}

#[tauri::command]
pub fn open_log_dir(app: AppHandle, state: State<'_, AppState>) -> Result<(), String> {
    use tauri_plugin_opener::OpenerExt;
    let dir = state.config.user_data_dir.display().to_string();
    app.opener()
        .open_path(dir, None::<&str>)
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn run_deep_cleanup(state: State<'_, AppState>) -> Result<(), String> {
    state.process_manager.stop().await;
    state.service_manager.remove().await;
    state.dnscrypt_manager.stop_and_uninstall().await;
    state.lan_manager.stop().await;
    cleanup::deep_cleanup().await;
    Ok(())
}

#[tauri::command]
pub async fn check_updates() -> Result<UpdateCheckResult, String> {
    updater::check_for_updates().await
}

#[tauri::command]
pub async fn download_and_install_update(
    app: AppHandle,
    download_url: String,
    asset_name: String,
    expected_sha256: Option<String>,
) -> Result<(), String> {
    if UPDATE_IN_PROGRESS.swap(true, Ordering::SeqCst) {
        return Err("UPDATE_ALREADY_RUNNING".to_string());
    }

    let app_for_progress = app.clone();
    let res = updater::download_and_launch_installer(
        &download_url,
        &asset_name,
        expected_sha256.as_deref(),
        move |progress| {
            let _ = app_for_progress.emit("update-progress", progress);
        },
    )
    .await;

    if let Err(err) = res {
        UPDATE_IN_PROGRESS.store(false, Ordering::SeqCst);
        return Err(err);
    }

    // Give the UI a brief moment to show "Installing..." then exit cleanly so NSIS can overwrite the binary.
    let app_to_exit = app.clone();
    tauri::async_runtime::spawn(async move {
        tokio::time::sleep(Duration::from_millis(350)).await;
        app_to_exit.exit(0);
    });
    Ok(())
}

#[tauri::command]
pub fn get_system_info(state: State<'_, AppState>) -> SystemInfo {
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
        config_dir: state.config.config_dir.display().to_string(),
        data_dir: state.config.user_data_dir.display().to_string(),
        bin_ready: state.config.winws2_exe_path().exists(),
        cygwin_ready: state.config.cygwin_bash_path().exists(),
    }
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
        state.process_manager.stop().await;
        let app_clone = app.clone();
        state
            .process_manager
            .start(strategy.clone(), mode, move || {
                let _ = app_clone.emit("zapret-crashed", ());
            })
            .await?;
        if svc_installed {
            let _ = state
                .service_manager
                .update_config_if_installed(strategy, mode)
                .await;
        }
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
