use std::fs;
use std::net::ToSocketAddrs;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tracing::{error, info, warn};

use crate::config::ConfigService;
use crate::dns::DnsManager;
use crate::service::{query_service_running, run_sc, scm_delete_service, scm_start_service, scm_stop_service};
use crate::zapret::{is_process_running_by_name, kill_process_tree_by_name};

#[cfg(windows)]
use std::os::windows::process::CommandExt;
#[cfg(windows)]
use crate::zapret::CREATE_NO_WINDOW;

const DNSCRYPT_SERVICE: &str = "dnscrypt-proxy";

#[derive(Clone)]
pub struct DnscryptManager {
    config: ConfigService,
    dns_manager: DnsManager,
    fallback_proc: Arc<Mutex<Option<Child>>>,
    last_health_check: Arc<Mutex<Option<Instant>>>,
}

impl DnscryptManager {
    pub fn new(config: ConfigService, dns_manager: DnsManager) -> Self {
        let mgr = Self {
            config,
            dns_manager,
            fallback_proc: Arc::new(Mutex::new(None)),
            last_health_check: Arc::new(Mutex::new(None)),
        };
        mgr.ensure_toml_exists(false);
        mgr
    }

    pub fn toml_path(&self) -> PathBuf {
        self.config.dnscrypt_dir().join("dnscrypt-proxy.toml")
    }

    pub fn ensure_toml_exists(&self, force_update: bool) {
        let path = self.toml_path();
        if !force_update && path.exists() {
            return;
        }
        if let Some(parent) = path.parent() {
            let _ = fs::create_dir_all(parent);
        }

        let conf = self.config.load_config();
        let raw_input = if conf.dnscrypt_server.trim().is_empty() {
            "google".to_string()
        } else {
            conf.dnscrypt_server.trim().to_string()
        };

        let is_custom = raw_input.to_ascii_lowercase().starts_with("sdns://");
        let server_name = if is_custom {
            "custom".to_string()
        } else {
            let lowered = raw_input.to_ascii_lowercase();
            if lowered == "adguard" {
                "adguard-dnscrypt".to_string()
            } else {
                escape_toml_basic(&lowered)
            }
        };

        let custom_block = if is_custom {
            format!(
                "  [static.'custom']\r\n  stamp = '{}'\r\n\r\n",
                escape_toml_literal(&raw_input)
            )
        } else {
            String::new()
        };

        let content = format!(
            "server_names = ['{server_name}']\r\n\
listen_addresses = ['127.0.0.1:53', '[::1]:53']\r\n\
max_clients = 250\r\n\
ipv4_servers = true\r\n\
ipv6_servers = false\r\n\
dnscrypt_servers = true\r\n\
doh_servers = true\r\n\
require_dnssec = false\r\n\
require_nolog = true\r\n\
require_nofilter = false\r\n\
fallback_resolvers = ['8.8.8.8:53', '1.1.1.1:53', '94.140.14.14:53']\r\n\
netprobe_address = '8.8.8.8:53'\r\n\
netprobe_timeout = 0\r\n\
keepalive = 30\r\n\
block_unqualified = true\r\n\
block_undelegated = true\r\n\
log_level = 2\r\n\
log_file = 'dnscrypt-proxy.log'\r\n\
log_file_latest = true\r\n\
cache = true\r\n\
cache_size = 4096\r\n\
cache_min_ttl = 2400\r\n\
cache_max_ttl = 86400\r\n\
cache_neg_min_ttl = 60\r\n\
cache_neg_max_ttl = 600\r\n\r\n\
[static]\r\n\
{custom_block}\
  [static.'adguard-dnscrypt']\r\n\
  stamp = 'sdns://AQMAAAAAAAAAETk0LjE0MC4xNC4xNDo1NDQzINErR_JS3PLCu_iZEIbq95zkSV2LFsigxDIuUso_OQhzIjIuZG5zY3J5cHQuZGVmYXVsdC5uczEuYWRndWFyZC5jb20'\r\n\r\n\
  [static.'google']\r\n\
  stamp = 'sdns://AgAAAAAAAAAABzguOC44LjgACmRucy5nb29nbGUKL2Rucy1xdWVyeQ'\r\n\r\n\
  [static.'quad9']\r\n\
  stamp = 'sdns://AgMAAAAAAAAABzkuOS45LjkADWRucy5xdWFkOS5uZXQKL2Rucy1xdWVyeQ'\r\n\r\n\
  [static.'cloudflare']\r\n\
  stamp = 'sdns://AgcAAAAAAAAABzEuMS4xLjEAEmRucy5jbG91ZGZsYXJlLmNvbQovZG5zLXF1ZXJ5'\r\n"
        );

        if let Err(e) = fs::write(&path, content) {
            error!("Failed to write dnscrypt-proxy.toml: {}", e);
        }
    }

    pub fn is_installed_and_running(&self) -> bool {
        {
            let mut guard = self.fallback_proc.lock().unwrap();
            if let Some(child) = guard.as_mut() {
                if matches!(child.try_wait(), Ok(None)) {
                    return true;
                }
                *guard = None;
            }
        }

        if query_service_running(DNSCRYPT_SERVICE).1 {
            return true;
        }
        is_process_running_by_name("dnscrypt-proxy")
    }

    pub async fn change_server(&self, server_name: String) -> Result<(), String> {
        let mut conf = self.config.load_config();
        conf.dnscrypt_server = server_name.clone();
        self.config.save_config(&conf)?;
        self.ensure_toml_exists(true);

        if self.is_installed_and_running() {
            info!("Switching DNSCrypt upstream to '{}', restarting...", server_name);
            let had_fallback = {
                let mut guard = self.fallback_proc.lock().unwrap();
                if let Some(mut child) = guard.take() {
                    let _ = child.kill();
                    let _ = child.wait();
                    true
                } else {
                    false
                }
            };

            if query_service_running(DNSCRYPT_SERVICE).0 {
                tokio::task::spawn_blocking(|| {
                    scm_stop_service(DNSCRYPT_SERVICE);
                    std::thread::sleep(Duration::from_millis(500));
                    scm_start_service(DNSCRYPT_SERVICE);
                })
                .await
                .ok();
                tokio::time::sleep(Duration::from_millis(900)).await;
            } else if had_fallback || is_process_running_by_name("dnscrypt-proxy") {
                let exe_path = self.config.dnscrypt_exe_path();
                let dir = self.config.dnscrypt_dir();
                let toml = self.toml_path();
                tokio::task::spawn_blocking(|| {
                    kill_process_tree_by_name("dnscrypt-proxy.exe");
                })
                .await
                .ok();
                tokio::time::sleep(Duration::from_millis(300)).await;
                let mut cmd = Command::new(&exe_path);
                cmd.args(["-config", &toml.display().to_string()])
                    .current_dir(&dir)
                    .stdout(Stdio::null())
                    .stderr(Stdio::null());
                #[cfg(windows)]
                cmd.creation_flags(CREATE_NO_WINDOW);
                if let Ok(child) = cmd.spawn() {
                    let mut guard = self.fallback_proc.lock().unwrap();
                    *guard = Some(child);
                }
                tokio::time::sleep(Duration::from_millis(600)).await;
            }
        }
        Ok(())
    }

    pub async fn install_and_start(&self) -> Result<bool, String> {
        // Always regenerate TOML so bundled netprobe_timeout=60 and server defaults never override user config.
        self.ensure_toml_exists(true);
        let exe_path = self.config.dnscrypt_exe_path();
        let dir = self.config.dnscrypt_dir();
        let toml = self.toml_path();

        if !exe_path.exists() {
            return Err(format!("DNSCrypt executable not found: {}", exe_path.display()));
        }

        let exe_bg = exe_path.clone();
        let dir_bg = dir.clone();
        let toml_bg = toml.clone();
        tokio::task::spawn_blocking(move || {
            kill_process_tree_by_name("dnscrypt-proxy.exe");
            scm_stop_service("SharedAccess");
            std::thread::sleep(Duration::from_millis(400));

            scm_start_service(DNSCRYPT_SERVICE);
            std::thread::sleep(Duration::from_millis(500));

            if !query_service_running(DNSCRYPT_SERVICE).1 && !is_process_running_by_name("dnscrypt-proxy") {
                run_direct(&exe_bg, &["-config", &toml_bg.display().to_string(), "-service", "install"], &dir_bg);
                std::thread::sleep(Duration::from_millis(300));
                let _ = run_sc(&["config", DNSCRYPT_SERVICE, "depend=", "Tcpip/Dhcp/Dnscache"]);
                let _ = run_sc(&["config", DNSCRYPT_SERVICE, "start=", "auto"]);
                let _ = run_sc(&[
                    "failure",
                    DNSCRYPT_SERVICE,
                    "reset=",
                    "86400",
                    "actions=",
                    "restart/5000/restart/5000/restart/5000",
                ]);
                run_direct(&exe_bg, &["-service", "start"], &dir_bg);
                std::thread::sleep(Duration::from_millis(600));
            }

            if !query_service_running(DNSCRYPT_SERVICE).1 && !is_process_running_by_name("dnscrypt-proxy") {
                let bin_path = format!(r#""{}" -config "{}""#, exe_bg.display(), toml_bg.display());
                let _ = run_sc(&[
                    "create",
                    DNSCRYPT_SERVICE,
                    "binPath=",
                    &bin_path,
                    "start=",
                    "auto",
                    "DisplayName=",
                    "DNSCrypt Encrypted DNS",
                ]);
                let _ = run_sc(&["config", DNSCRYPT_SERVICE, "depend=", "Tcpip/Dhcp/Dnscache"]);
                let _ = run_sc(&[
                    "failure",
                    DNSCRYPT_SERVICE,
                    "reset=",
                    "86400",
                    "actions=",
                    "restart/5000/restart/5000/restart/5000",
                ]);
                scm_start_service(DNSCRYPT_SERVICE);
                std::thread::sleep(Duration::from_millis(600));
            }
        })
        .await
        .ok();

        if !self.is_installed_and_running() {
            let mut cmd = Command::new(&exe_path);
            cmd.args(["-config", &toml.display().to_string()])
                .current_dir(&dir)
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            #[cfg(windows)]
            cmd.creation_flags(CREATE_NO_WINDOW);
            if let Ok(child) = cmd.spawn() {
                let mut guard = self.fallback_proc.lock().unwrap();
                *guard = Some(child);
            }
        }

        for _ in 0..6 {
            if self.is_installed_and_running() {
                self.dns_manager.set_localhost_dns().await;
                return Ok(true);
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
        Ok(false)
    }

    pub async fn stop_and_uninstall(&self) -> bool {
        self.dns_manager.reset_to_dhcp().await;

        let fallback = {
            let mut guard = self.fallback_proc.lock().unwrap();
            guard.take()
        };

        let exe_path = self.config.dnscrypt_exe_path();
        let dir = self.config.dnscrypt_dir();

        tokio::task::spawn_blocking(move || {
            if let Some(mut child) = fallback {
                let _ = child.kill();
                let _ = child.wait();
            }
            scm_delete_service(DNSCRYPT_SERVICE);
            if exe_path.exists() {
                run_direct(&exe_path, &["-service", "stop"], &dir);
                run_direct(&exe_path, &["-service", "uninstall"], &dir);
            }
            kill_process_tree_by_name("dnscrypt-proxy.exe");
        })
        .await
        .ok();

        tokio::time::sleep(Duration::from_millis(400)).await;
        true
    }

    /// Returns `true` if automatic fallback to Google DNS occurred.
    pub async fn check_and_recover_dns(&self) -> bool {
        let running = self.is_installed_and_running();
        let (summary, _) = self.dns_manager.get_current_dns_summary(running);
        if !summary.contains("127.0.0.1") && !summary.contains("DNSCrypt") {
            return false;
        }

        if test_dns_resolution().await {
            return false;
        }

        if !is_internet_connected().await {
            warn!("[DNSCrypt Recovery] No internet connectivity (ping 8.8.8.8 failed); skipping fallback.");
            return false;
        }

        warn!("[DNSCrypt Recovery] DNS stuck on 127.0.0.1; attempting service restart...");
        self.ensure_toml_exists(false);
        tokio::task::spawn_blocking(|| {
            kill_process_tree_by_name("dnscrypt-proxy.exe");
            std::thread::sleep(Duration::from_millis(500));
            scm_start_service(DNSCRYPT_SERVICE);
        })
        .await
        .ok();

        tokio::time::sleep(Duration::from_secs(3)).await;
        if test_dns_resolution().await {
            info!("[DNSCrypt Recovery] Restart succeeded.");
            return false;
        }

        warn!("[DNSCrypt Recovery] Falling back to Google DNS.");
        self.dns_manager.set_google_dns().await;
        true
    }

    pub async fn periodic_health_check(&self) -> bool {
        let due = {
            let mut guard = self.last_health_check.lock().unwrap();
            match *guard {
                Some(t) if t.elapsed() < Duration::from_secs(30) => false,
                _ => {
                    *guard = Some(Instant::now());
                    true
                }
            }
        };
        if !due {
            return false;
        }
        self.check_and_recover_dns().await
    }
}

async fn test_dns_resolution() -> bool {
    tokio::task::spawn_blocking(|| ("www.google.com", 80).to_socket_addrs().is_ok())
        .await
        .unwrap_or(false)
}

async fn is_internet_connected() -> bool {
    tokio::task::spawn_blocking(|| {
        let mut cmd = Command::new("ping.exe");
        cmd.args(["-n", "1", "-w", "2000", "8.8.8.8"])
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        #[cfg(windows)]
        cmd.creation_flags(CREATE_NO_WINDOW);
        cmd.status().map(|s| s.success()).unwrap_or(false)
    })
    .await
    .unwrap_or(false)
}

fn run_direct(exe: &PathBuf, args: &[&str], work_dir: &PathBuf) {
    let mut cmd = Command::new(exe);
    cmd.args(args)
        .current_dir(work_dir)
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    #[cfg(windows)]
    cmd.creation_flags(CREATE_NO_WINDOW);
    let _ = cmd.status();
}

fn escape_toml_literal(s: &str) -> String {
    s.replace(['\'', '\r', '\n'], "")
}

fn escape_toml_basic(s: &str) -> String {
    s.chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_' || *c == '.')
        .collect()
}
