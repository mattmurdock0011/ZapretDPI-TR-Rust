use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::config::ConfigService;
use crate::dns::run_powershell;
use crate::zapret::kill_process_tree_by_name;

#[cfg(windows)]
use std::os::windows::process::CommandExt;
#[cfg(windows)]
use crate::zapret::CREATE_NO_WINDOW;

#[derive(Clone)]
pub struct LanShareManager {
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

    pub fn is_active(&self) -> bool {
        let mut guard = self.proc_handle.lock().unwrap();
        if let Some(child) = guard.as_mut() {
            if matches!(child.try_wait(), Ok(None)) {
                return true;
            }
            *guard = None;
        }
        false
    }

    pub fn is_npcap_installed(&self) -> bool {
        let sys_root = std::env::var_os("SystemRoot")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
        let sys32 = sys_root.join("System32");
        sys32.join("Packet.dll").exists()
            || sys32.join("Npcap").join("Packet.dll").exists()
            || sys32.join("drivers").join("npcap.sys").exists()
    }

    pub async fn has_firewall_rule(&self) -> bool {
        let exe = self.config.go_pcap2socks_exe_path().display().to_string();
        let escaped = exe.replace('\'', "''");
        let script = format!(
            "Get-NetFirewallApplicationFilter -Program '{escaped}' -ErrorAction SilentlyContinue | Get-NetFirewallRule | Where-Object {{ $_.Action -eq 'Allow' -and $_.Enabled -eq 'True' }}"
        );
        tokio::task::spawn_blocking(move || run_powershell(&script).trim().len() > 10)
            .await
            .unwrap_or(false)
    }

    pub async fn start(&self) -> Result<bool, String> {
        let exe_path = self.config.go_pcap2socks_exe_path();
        if !exe_path.exists() {
            return Err(format!("go-pcap2socks not found: {}", exe_path.display()));
        }

        self.stop().await;

        let work_dir = self.config.go_pcap2socks_dir();
        let mut cmd = Command::new(&exe_path);
        cmd.current_dir(&work_dir)
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        #[cfg(windows)]
        cmd.creation_flags(CREATE_NO_WINDOW);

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
            kill_process_tree_by_name("go-pcap2socks.exe");
        })
        .await
        .ok();
    }
}
