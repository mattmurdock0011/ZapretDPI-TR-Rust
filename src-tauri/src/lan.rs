#[cfg(windows)]
use std::path::PathBuf;
use std::process::Child;
#[cfg(windows)]
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
#[cfg(windows)]
use std::time::Duration;

use crate::config::ConfigService;
#[cfg(windows)]
use crate::dns::run_powershell;
#[cfg(windows)]
use crate::zapret::{is_process_running_by_name, kill_process_tree_by_name, CREATE_NO_WINDOW};

#[cfg(windows)]
use std::os::windows::process::CommandExt;

#[derive(Clone)]
pub struct LanShareManager {
    #[allow(dead_code)]
    config: ConfigService,
    proc_handle: Arc<Mutex<Option<Child>>>,
}

impl LanShareManager {
    pub fn new(config: ConfigService) -> Self {
        Self {
            config,
            proc_handle: Arc::new(Mutex::new(None)),
        }
    }

    pub fn is_active_with_sys(&self, sys: Option<&sysinfo::System>) -> bool {
        let mut guard = self.proc_handle.lock().unwrap();
        if let Some(child) = guard.as_mut() {
            if matches!(child.try_wait(), Ok(None)) {
                return true;
            }
            *guard = None;
        }
        #[cfg(windows)]
        {
            match sys {
                Some(s) => crate::zapret::is_process_running_in_system(s, "go-pcap2socks"),
                None => is_process_running_by_name("go-pcap2socks"),
            }
        }
        #[cfg(not(windows))]
        {
            let _ = sys;
            false
        }
    }

    pub fn is_active(&self) -> bool {
        self.is_active_with_sys(None)
    }

    pub fn clear_memory_handles(&self) {
        let mut guard = self.proc_handle.lock().unwrap();
        if let Some(mut child) = guard.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }

    pub fn is_npcap_installed(&self) -> bool {
        #[cfg(windows)]
        {
            let sys_root = std::env::var_os("SystemRoot")
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
            let sys32 = sys_root.join("System32");
            sys32.join("Packet.dll").exists()
                || sys32.join("Npcap").join("Packet.dll").exists()
                || sys32.join("drivers").join("npcap.sys").exists()
        }
        #[cfg(not(windows))]
        {
            false
        }
    }

    pub async fn has_firewall_rule(&self) -> bool {
        #[cfg(windows)]
        {
            let exe = self.config.go_pcap2socks_exe_path().display().to_string();
            let escaped = exe.replace('\'', "''");
            let script = format!(
                "Get-NetFirewallApplicationFilter -Program '{escaped}' -ErrorAction SilentlyContinue | Get-NetFirewallRule | Where-Object {{ $_.Action -eq 'Allow' -and $_.Enabled -eq 'True' }}"
            );
            tokio::task::spawn_blocking(move || run_powershell(&script).trim().len() > 10)
                .await
                .unwrap_or(false)
        }
        #[cfg(not(windows))]
        {
            false
        }
    }

    pub async fn start(&self) -> Result<bool, String> {
        #[cfg(not(windows))]
        {
            return Err("LAN sharing via Npcap/go-pcap2socks is currently available on Windows.".to_string());
        }

        #[cfg(windows)]
        {
            let exe_path = self.config.go_pcap2socks_exe_path();
            let cfg_sync = self.config.clone();
            let req = exe_path.clone();
            tokio::task::spawn_blocking(move || cfg_sync.ensure_runtime_file_if_needed(&req))
                .await
                .ok();
            if !exe_path.exists() {
                return Err(format!("go-pcap2socks not found: {}", exe_path.display()));
            }

            self.stop().await;

            let work_dir = self.config.go_pcap2socks_dir();
            let mut cmd = Command::new(&exe_path);
            cmd.current_dir(&work_dir)
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .creation_flags(CREATE_NO_WINDOW);

            match cmd.spawn() {
                Ok(child) => {
                    {
                        let mut guard = self.proc_handle.lock().unwrap();
                        *guard = Some(child);
                    }
                    tokio::time::sleep(Duration::from_millis(600)).await;
                    Ok(self.is_active())
                }
                Err(e) => Err(e.to_string()),
            }
        }
    }

    pub async fn stop(&self) {
        let child_opt = {
            let mut guard = self.proc_handle.lock().unwrap();
            guard.take()
        };
        tokio::task::spawn_blocking(move || {
            if let Some(mut child) = child_opt {
                let _ = child.kill();
                let _ = child.wait();
            }
            #[cfg(windows)]
            kill_process_tree_by_name("go-pcap2socks.exe");
        })
        .await
        .ok();
    }
}
