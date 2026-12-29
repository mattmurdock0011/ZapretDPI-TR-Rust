#[cfg(windows)]
use std::ffi::OsString;
use std::fs;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::Duration;

use tracing::{error, info};
#[cfg(any(windows, target_os = "macos"))]
use tracing::warn;

use crate::config::ConfigService;
use crate::models::FilterMode;
#[cfg(windows)]
use crate::zapret::{
    cleanup_stale_windivert_drivers, ensure_cygwin_safe_for_scm, is_process_running_by_name,
    kill_process_tree_by_name,
};
use crate::zapret::ZapretProcessManager;

#[cfg(windows)]
use std::os::windows::process::CommandExt;
#[cfg(windows)]
use crate::zapret::CREATE_NO_WINDOW;

pub const SERVICE_NAME: &str = "ZapretService";
#[cfg(target_os = "linux")]
const LINUX_UNIT_NAME: &str = "zapretdpi-tr.service";
#[cfg(target_os = "macos")]
const MACOS_AGENT_LABEL: &str = "tr.zapretdpi.byedpi";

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

#[cfg(windows)]
pub fn scm_is_service_stopped(name: &str) -> bool {
    use windows_service::{
        service::{ServiceAccess, ServiceState},
        service_manager::{ServiceManager, ServiceManagerAccess},
    };

    let Ok(manager) = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
    else {
        return true;
    };
    let Ok(service) = manager.open_service(name, ServiceAccess::QUERY_STATUS) else {
        return true;
    };
    let Ok(status) = service.query_status() else {
        return false;
    };
    status.current_state == ServiceState::Stopped
}

#[cfg(target_os = "linux")]
pub fn query_service_running(name: &str) -> (bool, bool) {
    let unit = if name == SERVICE_NAME {
        LINUX_UNIT_NAME
    } else {
        name
    };
    let unit_path = PathBuf::from("/etc/systemd/system").join(unit);
    let installed = unit_path.exists()
        || Command::new("systemctl")
            .args(["is-enabled", unit])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
    let running = Command::new("systemctl")
        .args(["is-active", "--quiet", unit])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    (installed, running)
}

#[cfg(target_os = "macos")]
pub fn query_service_running(name: &str) -> (bool, bool) {
    if name != SERVICE_NAME {
        return (false, crate::zapret::is_process_running_by_name(name));
    }
    let plist = macos_launch_agent_plist();
    let installed = plist.exists();
    if !installed {
        return (false, false);
    }
    // Check launchd registration + live ciadpi process so disabled/stopped plists don't falsely match manual mode.
    let loaded = Command::new("launchctl")
        .args(["list", MACOS_AGENT_LABEL])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    let running = loaded && crate::zapret::is_process_running_by_name("ciadpi");
    (installed, running)
}

#[cfg(target_os = "macos")]
fn macos_launch_agent_plist() -> PathBuf {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/tmp"))
        .join("Library")
        .join("LaunchAgents")
        .join(format!("{MACOS_AGENT_LABEL}.plist"))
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

#[cfg(windows)]
pub fn run_sc(args: &[&str]) -> String {
    let mut cmd = Command::new("sc.exe");
    cmd.args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .creation_flags(CREATE_NO_WINDOW);
    match cmd.output() {
        Ok(out) => format!(
            "{} {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ),
        Err(_) => String::new(),
    }
}

#[cfg(not(windows))]
#[allow(dead_code)]
pub fn run_sc(_args: &[&str]) -> String {
    String::new()
}

#[cfg(windows)]
fn run_exe(exe: &PathBuf, args: &[&str]) -> String {
    let mut cmd = Command::new(exe);
    cmd.args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .creation_flags(CREATE_NO_WINDOW);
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
fn create_native_zapret_service(exe_path: PathBuf, args: Vec<String>) -> Result<(), String> {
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

#[cfg(windows)]
fn update_native_zapret_service_config(exe_path: PathBuf, args: Vec<String>) -> Result<(), String> {
    use windows_service::{
        service::{
            ServiceAccess, ServiceDependency, ServiceErrorControl, ServiceInfo, ServiceStartType,
            ServiceType,
        },
        service_manager::{ServiceManager, ServiceManagerAccess},
    };

    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .map_err(|e| format!("SCM open failed: {e}"))?;
    let service = manager
        .open_service(SERVICE_NAME, ServiceAccess::CHANGE_CONFIG)
        .map_err(|e| format!("Open service failed: {e}"))?;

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

    service
        .change_config(&info)
        .map_err(|e| format!("ChangeServiceConfig failed: {e}"))?;
    Ok(())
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

    pub fn status(&self) -> (bool, bool) {
        query_service_running(SERVICE_NAME)
    }

    pub fn is_installed(&self) -> bool {
        self.status().0
    }

    pub fn is_running(&self) -> bool {
        self.status().1
    }

    pub async fn install_and_start(
        &self,
        strategy: String,
        filter_mode: FilterMode,
    ) -> Result<bool, String> {
        self.config.verify_winws_runtime()?;

        #[cfg(target_os = "linux")]
        {
            return self.install_and_start_linux(strategy, filter_mode).await;
        }

        #[cfg(target_os = "macos")]
        {
            return self.install_and_start_macos(strategy, filter_mode).await;
        }

        #[cfg(target_os = "windows")]
        {
            // Validate strategy syntax/Lua preflight BEFORE stopping or modifying any existing service.
            self.process_manager
                .validate_preflight(&strategy, filter_mode)
                .await?;

            let (exe_path, args) = self
                .process_manager
                .build_command_tokens(&strategy, filter_mode);

            // If ZapretService is already installed, update it in-place (stop -> ChangeServiceConfig -> start)
            // instead of deleting & recreating, avoiding ERROR_SERVICE_MARKED_FOR_DELETE (1072).
            let already_installed = tokio::task::spawn_blocking(|| query_service_running(SERVICE_NAME).0)
                .await
                .unwrap_or(false);

            let create_res = if already_installed {
                let _ = self.stop_existing().await;
                let exe_in = exe_path.clone();
                let args_in = args.clone();
                // Separate config update from start: only fall back to delete+recreate if ChangeServiceConfig
                // fails; if config updated cleanly and StartService fails (e.g. Defender/driver conflict),
                // propagate that error without destroying the installed service or triggering MARKED_FOR_DELETE.
                let cfg_updated = tokio::task::spawn_blocking(move || {
                    for _ in 0..24 {
                        if scm_is_service_stopped(SERVICE_NAME)
                            && !is_process_running_by_name("winws2")
                        {
                            break;
                        }
                        std::thread::sleep(Duration::from_millis(150));
                    }
                    if is_process_running_by_name("winws2") {
                        kill_process_tree_by_name("winws2.exe");
                        for _ in 0..16 {
                            if scm_is_service_stopped(SERVICE_NAME) {
                                break;
                            }
                            std::thread::sleep(Duration::from_millis(150));
                        }
                    }
                    cleanup_stale_windivert_drivers();
                    update_native_zapret_service_config(exe_in, args_in)
                })
                .await
                .map_err(|e| e.to_string())?;
                if cfg_updated.is_ok() {
                    tokio::task::spawn_blocking(|| scm_start_service_result(SERVICE_NAME))
                        .await
                        .map_err(|e| e.to_string())?
                } else {
                    warn!(
                        "In-place ZapretService config update failed ({:?}); recreating service cleanly.",
                        cfg_updated
                    );
                    let _ = self.remove().await;
                    for _ in 0..16 {
                        if !self.is_installed() {
                            break;
                        }
                        tokio::time::sleep(Duration::from_millis(250)).await;
                    }
                    if is_process_running_by_name("winws2") {
                        return Err("CONFLICT_WINWS2".to_string());
                    }
                    tokio::task::spawn_blocking(move || {
                        cleanup_stale_windivert_drivers();
                        create_native_zapret_service(exe_path, args)?;
                        scm_start_service_result(SERVICE_NAME)
                    })
                    .await
                    .map_err(|e| e.to_string())?
                }
            } else {
                let _ = self.remove().await;
                if is_process_running_by_name("winws2") {
                    return Err("CONFLICT_WINWS2".to_string());
                }
                tokio::task::spawn_blocking(move || {
                    cleanup_stale_windivert_drivers();
                    create_native_zapret_service(exe_path, args)?;
                    scm_start_service_result(SERVICE_NAME)
                })
                .await
                .map_err(|e| e.to_string())?
            };

            if let Err(start_err) = create_res {
                warn!("Native ZapretService start returned error: {}", start_err);
                let diag = self
                    .process_manager
                    .diagnose_launch_failure(strategy, filter_mode)
                    .await;
                return Err(format!("SERVICE_START_FAILED:{start_err}\n{diag}"));
            }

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
    }

    #[cfg(target_os = "linux")]
    fn stage_linux_service_files(&self, strategy: &str, filter_mode: FilterMode) -> Result<(PathBuf, PathBuf, PathBuf), String> {
        use crate::zapret::{
            linux_iptables_cleanup_snippet, linux_iptables_setup_snippet, rewrite_linux_staged_args,
            shell_quote_posix, LINUX_ROOT_LOG_PATH, LINUX_ROOT_PID_PATH, LINUX_STAGED_BIN,
        };

        // Build tokens using root-owned /opt/zapretdpi-tr and /var/lib/zapretdpi-tr paths
        // (avoids $HOME dependencies at boot, noexec /home failures, and SELinux 203/EXEC).
        let (_user_exe, raw_args) = self
            .process_manager
            .build_command_tokens(strategy, filter_mode);
        let mut args = rewrite_linux_staged_args(&self.config, raw_args);
        // Do NOT pass --debug=@... (grows unbounded per packet on 24/7 systemd service); capture startup stderr instead.
        args.insert(0, format!("--pidfile={LINUX_ROOT_PID_PATH}"));
        args.insert(0, "--daemon".to_string());

        let cmdline = std::iter::once(shell_quote_posix(LINUX_STAGED_BIN))
            .chain(args.iter().map(|a| shell_quote_posix(a)))
            .collect::<Vec<_>>()
            .join(" ");

        let start_tmp = self.config.runtime_dir.join("zapret-service-start.sh");
        let stop_tmp = self.config.runtime_dir.join("zapret-service-stop.sh");
        let unit_tmp = self.config.runtime_dir.join(LINUX_UNIT_NAME);

        let pid_q = shell_quote_posix(LINUX_ROOT_PID_PATH);
        let log_q = shell_quote_posix(LINUX_ROOT_LOG_PATH);
        let start_script = format!(
            "#!/bin/sh\nset -e\ninstall -d -m 0755 /run/zapretdpi-tr /var/log/zapretdpi-tr /var/lib/zapretdpi-tr\nif [ ! -f /var/lib/zapretdpi-tr/autohostlist.txt ]; then : > /var/lib/zapretdpi-tr/autohostlist.txt; fi\nchown 65534:65534 /run/zapretdpi-tr /var/lib/zapretdpi-tr/autohostlist.txt 2>/dev/null || true\nchmod 644 /var/lib/zapretdpi-tr/autohostlist.txt 2>/dev/null || true\n{cleanup}\nrm -f {pid_q}\n: > {log_q}\nchmod 644 {log_q} 2>/dev/null || true\n{cmdline} >> {log_q} 2>&1\nchmod 644 {log_q} 2>/dev/null || true\n{setup}\n",
            cleanup = linux_iptables_cleanup_snippet(),
            cmdline = cmdline,
            setup = linux_iptables_setup_snippet()
        );
        let stop_script = format!(
            "#!/bin/sh\n{cleanup}\nif [ -f {pid_q} ] && [ ! -L {pid_q} ]; then\n  P=$(head -n 1 {pid_q} 2>/dev/null | tr -cd '0-9')\n  if [ -n \"$P\" ] && [ \"$(cat /proc/$P/comm 2>/dev/null)\" = 'nfqws2' ]; then\n    kill -TERM \"$P\" 2>/dev/null || true; sleep 0.2; kill -9 \"$P\" 2>/dev/null || true\n  fi\n  rm -f {pid_q}\nfi\npkill -x nfqws2 2>/dev/null || true\n",
            cleanup = linux_iptables_cleanup_snippet()
        );
        let unit_content = format!(
            "[Unit]\nDescription=ZapretDPI-TR (Zapret2 NFQUEUE)\nAfter=network-online.target\nWants=network-online.target\n\n[Service]\nType=forking\nRuntimeDirectory=zapretdpi-tr\nPIDFile={LINUX_ROOT_PID_PATH}\nExecStart=/opt/zapretdpi-tr/zapret-service-start.sh\nExecStopPost=/opt/zapretdpi-tr/zapret-service-stop.sh\nRestart=on-failure\nRestartSec=5\n\n[Install]\nWantedBy=multi-user.target\n"
        );

        fs::write(&start_tmp, start_script).map_err(|e| e.to_string())?;
        fs::write(&stop_tmp, stop_script).map_err(|e| e.to_string())?;
        fs::write(&unit_tmp, unit_content).map_err(|e| e.to_string())?;
        Ok((start_tmp, stop_tmp, unit_tmp))
    }

    #[cfg(target_os = "linux")]
    fn build_linux_install_cmd(
        &self,
        start_tmp: &PathBuf,
        stop_tmp: &PathBuf,
        unit_tmp: &PathBuf,
        preflight_cmd: &str,
        start_now: bool,
    ) -> String {
        use crate::zapret::{
            linux_iptables_cleanup_snippet, linux_stage_runtime_snippet, shell_quote_posix,
            LINUX_ROOT_LOG_PATH, LINUX_ROOT_PID_PATH,
        };
        let stage_snippet = linux_stage_runtime_snippet(&self.config);
        let start_q = shell_quote_posix(&start_tmp.display().to_string());
        let stop_q = shell_quote_posix(&stop_tmp.display().to_string());
        let unit_q = shell_quote_posix(&unit_tmp.display().to_string());
        let pid_q = shell_quote_posix(LINUX_ROOT_PID_PATH);
        let log_q = shell_quote_posix(LINUX_ROOT_LOG_PATH);
        let cleanup = linux_iptables_cleanup_snippet();
        let action = if start_now {
            format!(
                // Stop any running manual nfqws2 ONLY after staged `--intercept=0` preflight succeeded
                // (avoids double pkexec prompts and preserves a live manual session if preflight fails).
                "{cleanup} \
                 if [ -f {pid_q} ] && [ ! -L {pid_q} ]; then \
                   P=$(head -n 1 {pid_q} 2>/dev/null | tr -cd '0-9'); \
                   if [ -n \"$P\" ] && [ \"$(cat /proc/$P/comm 2>/dev/null)\" = 'nfqws2' ]; then \
                     kill -TERM \"$P\" 2>/dev/null || true; sleep 0.2; kill -9 \"$P\" 2>/dev/null || true; \
                   fi; \
                   rm -f {pid_q}; \
                 fi; \
                 pkill -x nfqws2 2>/dev/null || true; \
                 systemctl reset-failed {LINUX_UNIT_NAME} 2>/dev/null || true; \
                 if systemctl restart {LINUX_UNIT_NAME}; then \
                   systemctl enable {LINUX_UNIT_NAME}; \
                   rm -f /opt/zapretdpi-tr/zapret-service-start.sh.bak /etc/systemd/system/{LINUX_UNIT_NAME}.bak; \
                 else \
                   tail -n 15 {log_q} >&2 2>/dev/null || true; \
                   if [ \"$WAS_INSTALLED\" -eq 1 ] && [ -f /opt/zapretdpi-tr/zapret-service-start.sh.bak ]; then \
                     mv -f /opt/zapretdpi-tr/zapret-service-start.sh.bak /opt/zapretdpi-tr/zapret-service-start.sh; \
                     [ -f /etc/systemd/system/{LINUX_UNIT_NAME}.bak ] && mv -f /etc/systemd/system/{LINUX_UNIT_NAME}.bak /etc/systemd/system/{LINUX_UNIT_NAME}; \
                     systemctl daemon-reload 2>/dev/null || true; \
                     systemctl reset-failed {LINUX_UNIT_NAME} 2>/dev/null || true; \
                     if [ \"$WAS_ACTIVE\" -eq 1 ]; then systemctl restart {LINUX_UNIT_NAME} 2>/dev/null || true; fi; \
                   else \
                     systemctl disable --now {LINUX_UNIT_NAME} 2>/dev/null || true; \
                     rm -f /etc/systemd/system/{LINUX_UNIT_NAME} /opt/zapretdpi-tr/zapret-service-start.sh /opt/zapretdpi-tr/zapret-service-stop.sh; \
                     systemctl daemon-reload 2>/dev/null || true; \
                   fi; \
                   exit 1; \
                 fi"
            )
        } else {
            format!("rm -f /opt/zapretdpi-tr/zapret-service-start.sh.bak /etc/systemd/system/{LINUX_UNIT_NAME}.bak")
        };
        format!(
            "set -e; {stage_snippet} \
             command -v restorecon >/dev/null 2>&1 && restorecon -RF /opt/zapretdpi-tr /var/lib/zapretdpi-tr /var/log/zapretdpi-tr 2>/dev/null || true; \
             {preflight_cmd}; \
             WAS_INSTALLED=0; WAS_ACTIVE=0; \
             if [ -f /etc/systemd/system/{LINUX_UNIT_NAME} ]; then WAS_INSTALLED=1; cp -f /etc/systemd/system/{LINUX_UNIT_NAME} /etc/systemd/system/{LINUX_UNIT_NAME}.bak; fi; \
             if systemctl is-active --quiet {LINUX_UNIT_NAME}; then WAS_ACTIVE=1; fi; \
             if [ -f /opt/zapretdpi-tr/zapret-service-start.sh ]; then cp -f /opt/zapretdpi-tr/zapret-service-start.sh /opt/zapretdpi-tr/zapret-service-start.sh.bak; fi; \
             install -m 0755 -o root -g root {start_q} /opt/zapretdpi-tr/zapret-service-start.sh; \
             install -m 0755 -o root -g root {stop_q} /opt/zapretdpi-tr/zapret-service-stop.sh; \
             install -m 0644 -o root -g root {unit_q} /etc/systemd/system/{LINUX_UNIT_NAME}; \
             command -v restorecon >/dev/null 2>&1 && restorecon -F /opt/zapretdpi-tr/zapret-service-start.sh /opt/zapretdpi-tr/zapret-service-stop.sh /etc/systemd/system/{LINUX_UNIT_NAME} 2>/dev/null || true; \
             systemctl daemon-reload; {action}"
        )
    }

    #[cfg(target_os = "linux")]
    async fn install_and_start_linux(
        &self,
        strategy: String,
        filter_mode: FilterMode,
    ) -> Result<bool, String> {
        self.process_manager
            .validate_preflight(&strategy, filter_mode)
            .await?;
        let (start_tmp, stop_tmp, unit_tmp) = self.stage_linux_service_files(&strategy, filter_mode)?;
        let preflight_cmd = self
            .process_manager
            .build_linux_staged_preflight_cmd(&strategy, filter_mode);
        let install_cmd =
            self.build_linux_install_cmd(&start_tmp, &stop_tmp, &unit_tmp, &preflight_cmd, true);

        self.process_manager.set_suppress_crash_alerts(true);
        let res = tokio::task::spawn_blocking(move || crate::zapret::run_linux_privileged(&install_cmd))
            .await
            .map_err(|e| e.to_string())?;
        if let Err(err) = res {
            if !crate::zapret::is_process_running_by_name("nfqws2") || self.is_running() {
                self.process_manager.clear_memory_handles();
            } else {
                self.process_manager.set_suppress_crash_alerts(false);
            }
            return Err(format!("SERVICE_START_FAILED:{err}"));
        }
        // Systemd unit now owns nfqws2; clear manual watcher handles.
        self.process_manager.clear_memory_handles();

        tokio::time::sleep(Duration::from_millis(600)).await;
        Ok(self.is_running())
    }

    #[cfg(target_os = "macos")]
    fn write_macos_launch_agent_plist(&self, strategy: &str, filter_mode: FilterMode) -> Result<PathBuf, String> {
        use crate::zapret::MACOS_SOCKS_PORT;
        let (exe_path, args) = self
            .process_manager
            .build_byedpi_tokens(strategy, filter_mode, MACOS_SOCKS_PORT);
        let plist_path = macos_launch_agent_plist();
        if let Some(parent) = plist_path.parent() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }

        let mut prog_args = String::new();
        prog_args.push_str(&format!(
            "        <string>{}</string>\n",
            xml_escape(&exe_path.display().to_string())
        ));
        for a in &args {
            prog_args.push_str(&format!("        <string>{}</string>\n", xml_escape(a)));
        }

        let log_path = self.config.crash_log_path();
        let plist_xml = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>{MACOS_AGENT_LABEL}</string>
    <key>ProgramArguments</key>
    <array>
{prog_args}    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>StandardOutPath</key>
    <string>{log}</string>
    <key>StandardErrorPath</key>
    <string>{log}</string>
</dict>
</plist>
"#,
            log = xml_escape(&log_path.display().to_string())
        );

        fs::write(&plist_path, plist_xml).map_err(|e| e.to_string())?;
        Ok(plist_path)
    }

    #[cfg(target_os = "macos")]
    async fn install_and_start_macos(
        &self,
        strategy: String,
        filter_mode: FilterMode,
    ) -> Result<bool, String> {
        use crate::zapret::{has_any_macos_socks_proxy_enabled, set_macos_socks_proxy, MACOS_SOCKS_PORT};

        // Validate ByeDPI CLI flags BEFORE unloading or overwriting any working LaunchAgent.
        self.process_manager
            .validate_preflight(&strategy, filter_mode)
            .await?;

        // Reload LaunchAgent locally WITHOUT disabling/re-enabling an already-active system SOCKS5 proxy
        // (zero admin prompts on live strategy changes). Check actual proxy state rather than plist existence,
        // because a stopped LaunchAgent leaves its plist on disk with SOCKS5 proxy OFF.
        let proxy_was_active =
            tokio::task::spawn_blocking(|| has_any_macos_socks_proxy_enabled(MACOS_SOCKS_PORT))
                .await
                .unwrap_or(false);
        let existing_plist = macos_launch_agent_plist();
        let prev_plist_bytes = fs::read(&existing_plist).ok();
        let has_existing = existing_plist.exists() || crate::zapret::is_process_running_by_name("ciadpi");
        if has_existing {
            let existing_str = existing_plist.display().to_string();
            tokio::task::spawn_blocking(move || {
                let _ = Command::new("launchctl")
                    .args(["unload", "-w", &existing_str])
                    .status();
                if crate::zapret::is_process_running_by_name("ciadpi") {
                    crate::zapret::kill_process_tree_by_name("ciadpi");
                }
            })
            .await
            .ok();
            tokio::time::sleep(Duration::from_millis(250)).await;
        }

        let plist_path = self.write_macos_launch_agent_plist(&strategy, filter_mode)?;
        let plist_str = plist_path.display().to_string();
        let plist_for_rollback = plist_path.clone();

        let started = tokio::task::spawn_blocking(move || {
            let _ = Command::new("launchctl")
                .args(["load", "-w", &plist_str])
                .status();
            for _ in 0..12 {
                std::thread::sleep(Duration::from_millis(120));
                if std::net::TcpStream::connect_timeout(
                    &std::net::SocketAddr::from(([127, 0, 0, 1], MACOS_SOCKS_PORT)),
                    Duration::from_millis(150),
                )
                .is_ok()
                {
                    return true;
                }
            }
            false
        })
        .await
        .map_err(|e| e.to_string())?;

        if !started {
            let p = plist_for_rollback.display().to_string();
            let prev_for_start_fail = prev_plist_bytes.clone();
            let _ = tokio::task::spawn_blocking(move || {
                let _ = Command::new("launchctl").args(["unload", "-w", &p]).status();
                crate::zapret::kill_process_tree_by_name("ciadpi");
                if let Some(prev_bytes) = prev_for_start_fail {
                    if fs::write(&p, prev_bytes).is_ok() && proxy_was_active {
                        let _ = Command::new("launchctl").args(["load", "-w", &p]).status();
                        let mut restored = false;
                        for _ in 0..8 {
                            std::thread::sleep(Duration::from_millis(120));
                            if std::net::TcpStream::connect_timeout(
                                &std::net::SocketAddr::from(([127, 0, 0, 1], MACOS_SOCKS_PORT)),
                                Duration::from_millis(150),
                            )
                            .is_ok()
                            {
                                restored = true;
                                break;
                            }
                        }
                        if restored {
                            return;
                        }
                    }
                } else {
                    let _ = fs::remove_file(&p);
                }
                if proxy_was_active {
                    let _ = set_macos_socks_proxy(false, MACOS_SOCKS_PORT);
                }
            })
            .await;
            return Err("SERVICE_START_FAILED:ciadpi LaunchAgent failed to listen on 127.0.0.1:1080".to_string());
        }

        let proxy_res = tokio::task::spawn_blocking(|| set_macos_socks_proxy(true, MACOS_SOCKS_PORT))
            .await
            .map_err(|e| e.to_string())?;
        if let Err(err) = proxy_res {
            if proxy_was_active {
                warn!(
                    "macOS SOCKS5 proxy update skipped/failed during live LaunchAgent reload ({}); keeping replacement ciadpi LaunchAgent active.",
                    err
                );
            } else {
                let p = plist_for_rollback.display().to_string();
                let _ = tokio::task::spawn_blocking(move || {
                    let _ = Command::new("launchctl").args(["unload", "-w", &p]).status();
                    if let Some(prev_bytes) = prev_plist_bytes {
                        let _ = fs::write(&p, prev_bytes);
                    } else {
                        let _ = fs::remove_file(&p);
                    }
                    crate::zapret::kill_process_tree_by_name("ciadpi");
                })
                .await;
                return Err(format!("SERVICE_START_FAILED:{err}"));
            }
        }

        Ok(self.is_running())
    }

    pub async fn start_existing(
        &self,
        strategy: String,
        filter_mode: FilterMode,
    ) -> Result<bool, String> {
        self.config.verify_winws_runtime()?;
        if !self.is_installed() {
            return self.install_and_start(strategy, filter_mode).await;
        }

        #[cfg(target_os = "linux")]
        {
            use crate::zapret::{
                linux_iptables_cleanup_snippet, shell_quote_posix, LINUX_ROOT_LOG_PATH,
                LINUX_ROOT_PID_PATH,
            };
            let pid_q = shell_quote_posix(LINUX_ROOT_PID_PATH);
            let log_q = shell_quote_posix(LINUX_ROOT_LOG_PATH);
            let cleanup = linux_iptables_cleanup_snippet();
            let cmd = format!(
                "{cleanup} \
                 if [ -f {pid_q} ] && [ ! -L {pid_q} ]; then \
                   P=$(head -n 1 {pid_q} 2>/dev/null | tr -cd '0-9'); \
                   if [ -n \"$P\" ] && [ \"$(cat /proc/$P/comm 2>/dev/null)\" = 'nfqws2' ]; then \
                     kill -TERM \"$P\" 2>/dev/null || true; sleep 0.2; kill -9 \"$P\" 2>/dev/null || true; \
                   fi; \
                   rm -f {pid_q}; \
                 fi; \
                 pkill -x nfqws2 2>/dev/null || true; \
                 systemctl reset-failed {LINUX_UNIT_NAME} 2>/dev/null || true; \
                 if ! systemctl start {LINUX_UNIT_NAME}; then \
                   tail -n 15 {log_q} >&2 2>/dev/null || true; \
                   exit 1; \
                 fi"
            );
            self.process_manager.set_suppress_crash_alerts(true);
            let res = tokio::task::spawn_blocking(move || crate::zapret::run_linux_privileged(&cmd))
                .await
                .map_err(|e| e.to_string())?;
            if let Err(err) = res {
                if !crate::zapret::is_process_running_by_name("nfqws2") || self.is_running() {
                    self.process_manager.clear_memory_handles();
                } else {
                    self.process_manager.set_suppress_crash_alerts(false);
                }
                return Err(format!("SERVICE_START_FAILED:{err}"));
            }
            self.process_manager.clear_memory_handles();
            tokio::time::sleep(Duration::from_millis(500)).await;
            return Ok(self.is_running());
        }

        #[cfg(target_os = "macos")]
        {
            let plist = macos_launch_agent_plist().display().to_string();
            let plist_rollback = plist.clone();
            let ready = tokio::task::spawn_blocking(move || {
                let _ = Command::new("launchctl").args(["load", "-w", &plist]).status();
                for _ in 0..12 {
                    std::thread::sleep(Duration::from_millis(120));
                    if std::net::TcpStream::connect_timeout(
                        &std::net::SocketAddr::from(([127, 0, 0, 1], crate::zapret::MACOS_SOCKS_PORT)),
                        Duration::from_millis(150),
                    )
                    .is_ok()
                    {
                        return true;
                    }
                }
                false
            })
            .await
            .map_err(|e| e.to_string())?;
            if !ready {
                let _ = tokio::task::spawn_blocking(move || {
                    let _ = Command::new("launchctl").args(["unload", "-w", &plist_rollback]).status();
                })
                .await;
                return Err("SERVICE_START_FAILED:ciadpi LaunchAgent failed to listen on 127.0.0.1:1080".to_string());
            }
            let proxy_res = tokio::task::spawn_blocking(|| {
                crate::zapret::set_macos_socks_proxy(true, crate::zapret::MACOS_SOCKS_PORT)
            })
            .await
            .map_err(|e| e.to_string())?;
            if let Err(err) = proxy_res {
                let _ = tokio::task::spawn_blocking(move || {
                    let _ = Command::new("launchctl").args(["unload", "-w", &plist_rollback]).status();
                })
                .await;
                return Err(format!("SERVICE_START_FAILED:{err}"));
            }
            return Ok(self.is_running());
        }

        #[cfg(target_os = "windows")]
        {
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
    }

    pub async fn stop_existing(&self) -> Result<(), String> {
        #[cfg(target_os = "linux")]
        {
            tokio::task::spawn_blocking(|| {
                crate::zapret::run_linux_privileged(&format!(
                    "systemctl stop {LINUX_UNIT_NAME} 2>/dev/null || true; {}",
                    crate::zapret::linux_iptables_cleanup_snippet()
                ))
            })
            .await
            .map_err(|e| e.to_string())??;
            return Ok(());
        }

        #[cfg(target_os = "macos")]
        {
            let plist = macos_launch_agent_plist().display().to_string();
            tokio::task::spawn_blocking(move || {
                crate::zapret::set_macos_socks_proxy(false, crate::zapret::MACOS_SOCKS_PORT)?;
                // Pass -w so LaunchAgent stays disabled across reboots until started again.
                let _ = Command::new("launchctl").args(["unload", "-w", &plist]).status();
                crate::zapret::kill_process_tree_by_name("ciadpi");
                Ok::<(), String>(())
            })
            .await
            .map_err(|e| e.to_string())??;
            return Ok(());
        }

        #[cfg(target_os = "windows")]
        {
            tokio::task::spawn_blocking(|| {
                scm_stop_service(SERVICE_NAME);
                for _ in 0..24 {
                    if scm_is_service_stopped(SERVICE_NAME)
                        && !is_process_running_by_name("winws2")
                    {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(150));
                }
                if is_process_running_by_name("winws2") {
                    kill_process_tree_by_name("winws2.exe");
                    for _ in 0..16 {
                        if scm_is_service_stopped(SERVICE_NAME) {
                            break;
                        }
                        std::thread::sleep(Duration::from_millis(150));
                    }
                }
            })
            .await
            .ok();
            info!("ZapretService stopped.");
            Ok(())
        }
    }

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
            #[cfg(target_os = "windows")]
            {
                self.config.verify_winws_runtime()?;
                self.process_manager
                    .validate_preflight(&strategy, filter_mode)
                    .await?;
                let (exe_path, args) = self
                    .process_manager
                    .build_command_tokens(&strategy, filter_mode);
                let exe_clone = exe_path.clone();
                let args_clone = args.clone();
                let updated_in_place = tokio::task::spawn_blocking(move || {
                    update_native_zapret_service_config(exe_clone, args_clone)
                })
                .await
                .map_err(|e| e.to_string())?;
                if updated_in_place.is_err() {
                    self.remove().await?;
                    for _ in 0..16 {
                        if !self.is_installed() {
                            break;
                        }
                        tokio::time::sleep(Duration::from_millis(250)).await;
                    }
                    tokio::task::spawn_blocking(move || create_native_zapret_service(exe_path, args))
                        .await
                        .map_err(|e| e.to_string())??;
                }
            }
            #[cfg(target_os = "linux")]
            {
                // Validate preflight before updating root-owned /opt/zapretdpi-tr scripts
                self.process_manager
                    .validate_preflight(&strategy, filter_mode)
                    .await?;
                let (start_tmp, stop_tmp, unit_tmp) = self.stage_linux_service_files(&strategy, filter_mode)?;
                let preflight_cmd = self
                    .process_manager
                    .build_linux_staged_preflight_cmd(&strategy, filter_mode);
                let cmd = self.build_linux_install_cmd(
                    &start_tmp,
                    &stop_tmp,
                    &unit_tmp,
                    &preflight_cmd,
                    false,
                );
                tokio::task::spawn_blocking(move || crate::zapret::run_linux_privileged(&cmd))
                    .await
                    .map_err(|e| e.to_string())??;
            }
            #[cfg(target_os = "macos")]
            {
                self.process_manager
                    .validate_preflight(&strategy, filter_mode)
                    .await?;
                let _ = self.write_macos_launch_agent_plist(&strategy, filter_mode)?;
            }
        }
        Ok(())
    }

    pub async fn remove(&self) -> Result<(), String> {
        #[cfg(target_os = "linux")]
        {
            tokio::task::spawn_blocking(|| {
                crate::zapret::run_linux_privileged(&format!(
                    "systemctl disable --now {unit} 2>/dev/null || true; rm -f /etc/systemd/system/{unit}; rm -rf /opt/zapretdpi-tr/zapret-service-*.sh; systemctl daemon-reload 2>/dev/null || true; {cleanup} pkill -x nfqws2 2>/dev/null || true",
                    unit = LINUX_UNIT_NAME,
                    cleanup = crate::zapret::linux_iptables_cleanup_snippet()
                ))
            })
            .await
            .map_err(|e| e.to_string())??;
            return Ok(());
        }

        #[cfg(target_os = "macos")]
        {
            let plist = macos_launch_agent_plist();
            tokio::task::spawn_blocking(move || {
                crate::zapret::set_macos_socks_proxy(false, crate::zapret::MACOS_SOCKS_PORT)?;
                if plist.exists() {
                    let _ = Command::new("launchctl")
                        .args(["unload", "-w", &plist.display().to_string()])
                        .status();
                    let _ = fs::remove_file(&plist);
                }
                crate::zapret::kill_process_tree_by_name("ciadpi");
                Ok::<(), String>(())
            })
            .await
            .map_err(|e| e.to_string())??;
            return Ok(());
        }

        #[cfg(target_os = "windows")]
        {
            let winws_dir = self.config.zapret_winws_dir();
            tokio::task::spawn_blocking(move || {
                let legacy_exe = winws_dir.join("zapret-service.exe");
                if legacy_exe.exists() {
                    let _ = run_exe(&legacy_exe, &["stop"]);
                    std::thread::sleep(Duration::from_millis(500));
                    let _ = run_exe(&legacy_exe, &["uninstall"]);
                    let _ = fs::remove_file(&legacy_exe);
                    let _ = fs::remove_file(winws_dir.join("zapret-service.xml"));
                }

                let mut sch1 = Command::new("schtasks.exe");
                sch1.args(["/end", "/tn", SERVICE_NAME])
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .creation_flags(CREATE_NO_WINDOW);
                let _ = sch1.status();

                let mut sch2 = Command::new("schtasks.exe");
                sch2.args(["/delete", "/tn", SERVICE_NAME, "/f"])
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .creation_flags(CREATE_NO_WINDOW);
                let _ = sch2.status();

                scm_stop_service(SERVICE_NAME);
                for _ in 0..24 {
                    if scm_is_service_stopped(SERVICE_NAME)
                        && !is_process_running_by_name("winws2")
                    {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(150));
                }
                if is_process_running_by_name("winws2") {
                    kill_process_tree_by_name("winws2.exe");
                    for _ in 0..16 {
                        if scm_is_service_stopped(SERVICE_NAME) {
                            break;
                        }
                        std::thread::sleep(Duration::from_millis(150));
                    }
                }
                scm_delete_service(SERVICE_NAME);
                std::thread::sleep(Duration::from_millis(250));
                cleanup_stale_windivert_drivers();
            })
            .await
            .ok();
            Ok(())
        }
    }

    pub async fn restart_if_installed(&self) {
        if !self.is_installed() {
            return;
        }
        info!("Restarting Zapret service for recovery...");

        #[cfg(target_os = "linux")]
        {
            tokio::task::spawn_blocking(|| {
                let _ = crate::zapret::run_linux_privileged(&format!(
                    "systemctl reset-failed {LINUX_UNIT_NAME} 2>/dev/null || true; systemctl restart {LINUX_UNIT_NAME}"
                ));
            })
            .await
            .ok();
            return;
        }

        #[cfg(target_os = "macos")]
        {
            let plist = macos_launch_agent_plist().display().to_string();
            tokio::task::spawn_blocking(move || {
                let _ = Command::new("launchctl").args(["unload", &plist]).status();
                std::thread::sleep(Duration::from_millis(300));
                let _ = Command::new("launchctl").args(["load", "-w", &plist]).status();
                let _ = crate::zapret::set_macos_socks_proxy(true, crate::zapret::MACOS_SOCKS_PORT);
            })
            .await
            .ok();
            return;
        }

        #[cfg(target_os = "windows")]
        {
            tokio::task::spawn_blocking(|| {
                scm_stop_service(SERVICE_NAME);
                for _ in 0..24 {
                    if scm_is_service_stopped(SERVICE_NAME) && !is_process_running_by_name("winws2") {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(150));
                }
                if is_process_running_by_name("winws2") {
                    kill_process_tree_by_name("winws2.exe");
                    for _ in 0..16 {
                        if scm_is_service_stopped(SERVICE_NAME) {
                            break;
                        }
                        std::thread::sleep(Duration::from_millis(150));
                    }
                }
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

#[cfg(target_os = "macos")]
fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

#[allow(dead_code)]
pub fn log_service_error(context: &str, msg: &str) {
    error!("[{}] {}", context, msg);
}
