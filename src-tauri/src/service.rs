use std::ffi::OsString;
use std::fs;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::Duration;

use tracing::{error, info, warn};

use crate::config::ConfigService;
use crate::models::FilterMode;
use crate::zapret::{
    cleanup_stale_windivert_drivers, ensure_cygwin_safe_for_scm, is_process_running_by_name,
    kill_process_tree_by_name, ZapretProcessManager,
};

#[cfg(windows)]
use std::os::windows::process::CommandExt;
#[cfg(windows)]
use crate::zapret::CREATE_NO_WINDOW;

pub const SERVICE_NAME: &str = "ZapretService";

#[cfg(windows)]
pub fn query_service_running(name: &str) -> (bool, bool) {
    use windows_service::{
        service::{ServiceAccess, ServiceState},
        service_manager::{ServiceManager, ServiceManagerAccess},
    };

    let Ok(manager) = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
    else {
        return (false, false);
    };
    let Ok(service) = manager.open_service(name, ServiceAccess::QUERY_STATUS) else {
        return (false, false);
    };
    let Ok(status) = service.query_status() else {
        return (true, false);
    };
    let running = matches!(
        status.current_state,
        ServiceState::Running | ServiceState::StartPending
    );
    (true, running)
}

#[cfg(not(windows))]
pub fn query_service_running(_name: &str) -> (bool, bool) {
    (false, false)
}

#[cfg(windows)]
pub fn scm_stop_service(name: &str) {
    use windows_service::{
        service::ServiceAccess,
        service_manager::{ServiceManager, ServiceManagerAccess},
    };
    if let Ok(manager) = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
    {
        if let Ok(service) =
            manager.open_service(name, ServiceAccess::STOP | ServiceAccess::QUERY_STATUS)
        {
            let _ = service.stop();
        }
    }
}

#[cfg(not(windows))]
pub fn scm_stop_service(_name: &str) {}

#[cfg(windows)]
pub fn scm_start_service(name: &str) {
    use std::ffi::OsStr;
    use windows_service::{
        service::ServiceAccess,
        service_manager::{ServiceManager, ServiceManagerAccess},
    };
    if let Ok(manager) = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
    {
        if let Ok(service) = manager.open_service(name, ServiceAccess::START) {
            let _ = service.start(&[] as &[&OsStr]);
        }
    }
}

#[cfg(not(windows))]
pub fn scm_start_service(_name: &str) {}

#[cfg(windows)]
pub fn scm_start_service_result(name: &str) -> Result<(), String> {
    use std::ffi::OsStr;
    use windows_service::{
        service::ServiceAccess,
        service_manager::{ServiceManager, ServiceManagerAccess},
    };
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .map_err(|e| format!("SCM connect failed: {e}"))?;
    let service = manager
        .open_service(name, ServiceAccess::START | ServiceAccess::QUERY_STATUS)
        .map_err(|e| format!("Open service '{name}' failed: {e}"))?;
    service
        .start(&[] as &[&OsStr])
        .map_err(|e| format!("Start service '{name}' failed: {e}"))?;
    Ok(())
}

#[cfg(not(windows))]
pub fn scm_start_service_result(_name: &str) -> Result<(), String> {
    Err("Windows only".to_string())
}

#[cfg(windows)]
pub fn scm_delete_service(name: &str) {
    use windows_service::{
        service::ServiceAccess,
        service_manager::{ServiceManager, ServiceManagerAccess},
    };
    if let Ok(manager) = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
    {
        if let Ok(service) = manager.open_service(name, ServiceAccess::STOP | ServiceAccess::DELETE)
        {
            let _ = service.stop();
            let _ = service.delete();
        }
    }
}

#[cfg(not(windows))]
pub fn scm_delete_service(_name: &str) {}

pub fn run_sc(args: &[&str]) -> String {
    let mut cmd = Command::new("sc.exe");
    cmd.args(args).stdout(Stdio::piped()).stderr(Stdio::piped());
    #[cfg(windows)]
    cmd.creation_flags(CREATE_NO_WINDOW);
    match cmd.output() {
        Ok(out) => format!(
            "{} {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ),
        Err(_) => String::new(),
    }
}

fn run_exe(exe: &PathBuf, args: &[&str]) -> String {
    let mut cmd = Command::new(exe);
    cmd.args(args).stdout(Stdio::piped()).stderr(Stdio::piped());
    #[cfg(windows)]
    cmd.creation_flags(CREATE_NO_WINDOW);
    match cmd.output() {
        Ok(out) => format!(
            "{} {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ),
        Err(e) => e.to_string(),
    }
}

#[cfg(windows)]
fn create_native_zapret_service(
    exe_path: PathBuf,
    args: Vec<String>,
) -> Result<(), String> {
    use windows_service::{
        service::{
            ServiceAccess, ServiceDependency, ServiceErrorControl, ServiceInfo, ServiceStartType,
            ServiceType,
        },
        service_manager::{ServiceManager, ServiceManagerAccess},
    };

    let manager = ServiceManager::local_computer(
        None::<&str>,
        ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE,
    )
    .map_err(|e| format!("SCM open failed (run as Administrator): {e}"))?;

    let info = ServiceInfo {
        name: OsString::from(SERVICE_NAME),
        display_name: OsString::from("Zapret DPI Bypass"),
        service_type: ServiceType::OWN_PROCESS,
        start_type: ServiceStartType::AutoStart,
        error_control: ServiceErrorControl::Normal,
        executable_path: exe_path,
        launch_arguments: args
            .into_iter()
            .map(|a| OsString::from(ensure_cygwin_safe_for_scm(&a)))
            .collect(),
        dependencies: vec![ServiceDependency::Service(OsString::from("Tcpip"))],
        account_name: None,
        account_password: None,
    };

    let service = manager
        .create_service(
            &info,
            ServiceAccess::CHANGE_CONFIG | ServiceAccess::START | ServiceAccess::QUERY_STATUS,
        )
        .map_err(|e| format!("CreateService failed: {e}"))?;

    let _ = service.set_description("Zapret2 (winws2) DPI Bypass native Windows service");
    let _ = run_sc(&[
        "failure",
        SERVICE_NAME,
        "reset=",
        "86400",
        "actions=",
        "restart/5000/restart/10000/restart/30000",
    ]);
    Ok(())
}

#[cfg(not(windows))]
fn create_native_zapret_service(_exe_path: PathBuf, _args: Vec<String>) -> Result<(), String> {
    Err("Windows only".to_string())
}

#[derive(Clone)]
pub struct WindowsServiceManager {
    config: ConfigService,
    process_manager: ZapretProcessManager,
}

impl WindowsServiceManager {
    pub fn new(config: ConfigService, process_manager: ZapretProcessManager) -> Self {
        Self {
            config,
            process_manager,
        }
    }

    pub fn is_installed(&self) -> bool {
        query_service_running(SERVICE_NAME).0
    }

    pub fn is_running(&self) -> bool {
        query_service_running(SERVICE_NAME).1
    }

    /// Registers `winws2.exe` directly as a native Windows Service (no WinSW wrapper needed)
    /// and starts it via SCM, returning exact diagnostic details on any failure.
    pub async fn install_and_start(
        &self,
        strategy: String,
        filter_mode: FilterMode,
    ) -> Result<bool, String> {
        self.config.verify_winws_runtime()?;
        self.remove().await;

        // Wait until SCM finishes deleting the previous registration (avoids ERROR_SERVICE_MARKED_FOR_DELETE).
        for _ in 0..16 {
            if !self.is_installed() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }

        if is_process_running_by_name("winws2") {
            return Err("CONFLICT_WINWS2".to_string());
        }

        tokio::task::spawn_blocking(cleanup_stale_windivert_drivers)
            .await
            .ok();

        // Validate CLI flags, Lua scripts, and WinDivert driver before creating SCM service.
        self.process_manager
            .validate_preflight(&strategy, filter_mode)
            .await?;

        let (exe_path, args) = self
            .process_manager
            .build_command_tokens(&strategy, filter_mode);

        let create_res = tokio::task::spawn_blocking(move || {
            cleanup_stale_windivert_drivers();
            create_native_zapret_service(exe_path, args)?;
            scm_start_service_result(SERVICE_NAME)
        })
        .await
        .map_err(|e| e.to_string())?;

        if let Err(start_err) = create_res {
            warn!("Native ZapretService start returned error: {}", start_err);
            let diag = self
                .process_manager
                .diagnose_launch_failure(strategy, filter_mode)
                .await;
            return Err(format!("SERVICE_START_FAILED:{start_err}\n{diag}"));
        }

        // Verify service transitions to Running and remains alive (catches immediate WinDivert exit).
        for _ in 0..12 {
            tokio::time::sleep(Duration::from_millis(400)).await;
            if self.is_running() {
                tokio::time::sleep(Duration::from_millis(800)).await;
                if self.is_running() {
                    info!("Native ZapretService (winws2.exe) installed and running.");
                    return Ok(true);
                }
            }
        }

        let diag = self
            .process_manager
            .diagnose_launch_failure(strategy, filter_mode)
            .await;
        warn!("ZapretService did not stay running. Diagnostics: {}", diag);
        Err(format!("SERVICE_START_FAILED:{diag}"))
    }

    /// Starts an already-installed stopped ZapretService.
    pub async fn start_existing(
        &self,
        strategy: String,
        filter_mode: FilterMode,
    ) -> Result<bool, String> {
        self.config.verify_winws_runtime()?;
        if !self.is_installed() {
            return self.install_and_start(strategy, filter_mode).await;
        }

        let start_res = tokio::task::spawn_blocking(|| {
            cleanup_stale_windivert_drivers();
            scm_start_service_result(SERVICE_NAME)
        })
        .await
        .map_err(|e| e.to_string())?;

        if let Err(err) = start_res {
            let diag = self
                .process_manager
                .diagnose_launch_failure(strategy, filter_mode)
                .await;
            return Err(format!("SERVICE_START_FAILED:{err}\n{diag}"));
        }

        for _ in 0..12 {
            tokio::time::sleep(Duration::from_millis(400)).await;
            if self.is_running() {
                tokio::time::sleep(Duration::from_millis(600)).await;
                if self.is_running() {
                    info!("ZapretService started successfully.");
                    return Ok(true);
                }
            }
        }

        let diag = self
            .process_manager
            .diagnose_launch_failure(strategy, filter_mode)
            .await;
        Err(format!("SERVICE_START_FAILED:{diag}"))
    }

    /// Stops ZapretService cleanly while keeping it registered.
    pub async fn stop_existing(&self) -> Result<(), String> {
        tokio::task::spawn_blocking(|| {
            scm_stop_service(SERVICE_NAME);
        })
        .await
        .ok();

        for _ in 0..12 {
            tokio::time::sleep(Duration::from_millis(300)).await;
            if !self.is_running() {
                break;
            }
        }
        tokio::task::spawn_blocking(|| {
            if is_process_running_by_name("winws2") {
                kill_process_tree_by_name("winws2.exe");
            }
        })
        .await
        .ok();
        info!("ZapretService stopped.");
        Ok(())
    }

    /// Updates ZapretService parameters when user changes strategy/filter mode.
    pub async fn update_config_if_installed(
        &self,
        strategy: String,
        filter_mode: FilterMode,
    ) -> Result<(), String> {
        if !self.is_installed() {
            return Ok(());
        }
        let was_running = self.is_running();
        if was_running {
            self.install_and_start(strategy, filter_mode).await?;
        } else {
            // Re-register with updated args while keeping it stopped.
            self.config.verify_winws_runtime()?;
            self.remove().await;
            for _ in 0..16 {
                if !self.is_installed() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(250)).await;
            }
            let (exe_path, args) = self
                .process_manager
                .build_command_tokens(&strategy, filter_mode);
            tokio::task::spawn_blocking(move || create_native_zapret_service(exe_path, args))
                .await
                .map_err(|e| e.to_string())??;
        }
        Ok(())
    }

    pub async fn remove(&self) {
        let winws_dir = self.config.zapret_winws_dir();
        tokio::task::spawn_blocking(move || {
            // Clean up any legacy WinSW service files from older C#/v1.0.0 installations.
            let legacy_exe = winws_dir.join("zapret-service.exe");
            if legacy_exe.exists() {
                let _ = run_exe(&legacy_exe, &["stop"]);
                std::thread::sleep(Duration::from_millis(500));
                let _ = run_exe(&legacy_exe, &["uninstall"]);
                let _ = fs::remove_file(&legacy_exe);
                let _ = fs::remove_file(winws_dir.join("zapret-service.xml"));
            }

            // Legacy scheduled task cleanup
            let mut sch1 = Command::new("schtasks.exe");
            sch1.args(["/end", "/tn", SERVICE_NAME])
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            #[cfg(windows)]
            sch1.creation_flags(CREATE_NO_WINDOW);
            let _ = sch1.status();

            let mut sch2 = Command::new("schtasks.exe");
            sch2.args(["/delete", "/tn", SERVICE_NAME, "/f"])
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            #[cfg(windows)]
            sch2.creation_flags(CREATE_NO_WINDOW);
            let _ = sch2.status();

            scm_stop_service(SERVICE_NAME);
            std::thread::sleep(Duration::from_millis(350));
            scm_delete_service(SERVICE_NAME);

            kill_process_tree_by_name("winws2.exe");
            std::thread::sleep(Duration::from_millis(250));
            cleanup_stale_windivert_drivers();
        })
        .await
        .ok();
    }

    pub async fn restart_if_installed(&self) {
        if self.is_installed() {
            info!("Restarting ZapretService for recovery...");
            tokio::task::spawn_blocking(|| {
                scm_stop_service(SERVICE_NAME);
                std::thread::sleep(Duration::from_millis(800));
                cleanup_stale_windivert_drivers();
                scm_start_service(SERVICE_NAME);
            })
            .await
            .ok();
            for _ in 0..10 {
                tokio::time::sleep(Duration::from_millis(500)).await;
                if self.is_running() {
                    break;
                }
            }
        }
    }
}

pub fn log_service_error(context: &str, msg: &str) {
    error!("[{}] {}", context, msg);
}
