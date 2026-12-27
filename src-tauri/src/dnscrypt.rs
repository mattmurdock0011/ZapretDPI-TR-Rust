use std::fs;
use std::net::ToSocketAddrs;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tracing::{error, info, warn};

use crate::config::ConfigService;
use crate::dns::DnsManager;
#[cfg(windows)]
use crate::service::{query_service_running, run_sc, scm_delete_service, scm_start_service, scm_stop_service};
#[cfg(not(windows))]
use crate::service::query_service_running;
use crate::zapret::is_process_running_by_name;
#[cfg(not(target_os = "linux"))]
use crate::zapret::kill_process_tree_by_name;

#[cfg(windows)]
use std::os::windows::process::CommandExt;
#[cfg(windows)]
use crate::zapret::CREATE_NO_WINDOW;

#[cfg(windows)]
const DNSCRYPT_SERVICE: &str = "dnscrypt-proxy";
#[cfg(target_os = "linux")]
const LINUX_DNSCRYPT_UNIT: &str = "zapretdpi-dnscrypt.service";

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

        let nl = if cfg!(windows) { "\r\n" } else { "\n" };
        let listen = if cfg!(windows) {
            "['127.0.0.1:53', '[::1]:53']"
        } else {
            "['127.0.0.1:53']"
        };

        let custom_block = if is_custom {
            format!(
                "  [static.'custom']{nl}  stamp = '{}'{nl}{nl}",
                escape_toml_literal(&raw_input)
            )
        } else {
            String::new()
        };

        let content = format!(
            "server_names = ['{server_name}']{nl}\
listen_addresses = {listen}{nl}\
max_clients = 250{nl}\
ipv4_servers = true{nl}\
ipv6_servers = false{nl}\
dnscrypt_servers = true{nl}\
doh_servers = true{nl}\
require_dnssec = false{nl}\
require_nolog = true{nl}\
require_nofilter = false{nl}\
fallback_resolvers = ['8.8.8.8:53', '1.1.1.1:53', '94.140.14.14:53']{nl}\
netprobe_address = '8.8.8.8:53'{nl}\
netprobe_timeout = 0{nl}\
keepalive = 30{nl}\
block_unqualified = true{nl}\
block_undelegated = true{nl}\
log_level = 2{nl}\
log_file = 'dnscrypt-proxy.log'{nl}\
log_file_latest = true{nl}\
cache = true{nl}\
cache_size = 4096{nl}\
cache_min_ttl = 2400{nl}\
cache_max_ttl = 86400{nl}\
cache_neg_min_ttl = 60{nl}\
cache_neg_max_ttl = 600{nl}{nl}\
[static]{nl}\
{custom_block}\
  [static.'adguard-dnscrypt']{nl}\
  stamp = 'sdns://AQMAAAAAAAAAETk0LjE0MC4xNC4xNDo1NDQzINErR_JS3PLCu_iZEIbq95zkSV2LFsigxDIuUso_OQhzIjIuZG5zY3J5cHQuZGVmYXVsdC5uczEuYWRndWFyZC5jb20'{nl}{nl}\
  [static.'google']{nl}\
  stamp = 'sdns://AgAAAAAAAAAABzguOC44LjgACmRucy5nb29nbGUKL2Rucy1xdWVyeQ'{nl}{nl}\
  [static.'quad9']{nl}\
  stamp = 'sdns://AgMAAAAAAAAABzkuOS45LjkADWRucy5xdWFkOS5uZXQKL2Rucy1xdWVyeQ'{nl}{nl}\
  [static.'cloudflare']{nl}\
  stamp = 'sdns://AgcAAAAAAAAABzEuMS4xLjEAEmRucy5jbG91ZGZsYXJlLmNvbQovZG5zLXF1ZXJ5'{nl}"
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

        #[cfg(target_os = "windows")]
        if query_service_running(DNSCRYPT_SERVICE).1 {
            return true;
        }
        #[cfg(target_os = "linux")]
        if query_service_running(LINUX_DNSCRYPT_UNIT).1 {
            return true;
        }
        #[cfg(target_os = "macos")]
        if query_service_running("dnscrypt-proxy").1 {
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

            #[cfg(target_os = "linux")]
            {
                let _ = self.install_and_start().await?;
                return Ok(());
            }

            #[cfg(target_os = "macos")]
            {
                let _ = self.install_and_start().await?;
                return Ok(());
            }

            #[cfg(target_os = "windows")]
            {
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
                        .stderr(Stdio::null())
                        .creation_flags(CREATE_NO_WINDOW);
                    if let Ok(child) = cmd.spawn() {
                        let mut guard = self.fallback_proc.lock().unwrap();
                        *guard = Some(child);
                    }
                    tokio::time::sleep(Duration::from_millis(600)).await;
                }
            }
        }
        Ok(())
    }

    pub async fn install_and_start(&self) -> Result<bool, String> {
        self.ensure_toml_exists(true);
        let exe_path = self.config.dnscrypt_exe_path();
        let dir = self.config.dnscrypt_dir();
        let toml = self.toml_path();

        if !exe_path.exists() {
            return Err(format!("DNSCrypt executable not found: {}", exe_path.display()));
        }

        #[cfg(target_os = "linux")]
        {
            use crate::zapret::{run_linux_privileged, shell_quote_posix};
            let unit_tmp = self.config.runtime_dir.join(LINUX_DNSCRYPT_UNIT);
            let q_dir = dir.display().to_string().replace('\\', "\\\\").replace('"', "\\\"");
            let q_exe = exe_path.display().to_string().replace('\\', "\\\\").replace('"', "\\\"");
            let q_toml = toml.display().to_string().replace('\\', "\\\\").replace('"', "\\\"");
            let unit = format!(
                "[Unit]\nDescription=ZapretDPI-TR DNSCrypt Encrypted DNS\nAfter=network-online.target\nWants=network-online.target\n\n[Service]\nType=simple\nWorkingDirectory=\"{q_dir}\"\nExecStart=\"{q_exe}\" -config \"{q_toml}\"\nRestart=on-failure\nRestartSec=5\n\n[Install]\nWantedBy=multi-user.target\n"
            );
            fs::write(&unit_tmp, unit).map_err(|e| e.to_string())?;
            let dns_snippet = crate::dns::linux_set_dns_snippet(&["127.0.0.1"]);
            let script = format!(
                "set -e; cp {tmp} /etc/systemd/system/{unit}; chmod 644 /etc/systemd/system/{unit}; systemctl daemon-reload; systemctl enable {unit}; systemctl restart {unit}; READY=0; for i in 1 2 3 4 5 6; do if systemctl is-active --quiet {unit}; then READY=1; break; fi; sleep 0.5; done; if [ \"$READY\" -eq 1 ]; then {dns_snippet} else exit 1; fi",
                tmp = shell_quote_posix(&unit_tmp.display().to_string()),
                unit = LINUX_DNSCRYPT_UNIT
            );
            tokio::task::spawn_blocking(move || run_linux_privileged(&script))
                .await
                .map_err(|e| e.to_string())??;
            return Ok(self.is_installed_and_running());
        }

        #[cfg(target_os = "macos")]
        {
            let exe_str = exe_path.display().to_string();
            let toml_str = toml.display().to_string();
            let dir_str = dir.display().to_string();
            tokio::task::spawn_blocking(move || {
                let dns_snippet = crate::dns::macos_set_dns_admin_snippet("127.0.0.1");
                let shell = format!(
                    "cd '{}' && ./dnscrypt-proxy -service stop >/dev/null 2>&1 || true; ./dnscrypt-proxy -service uninstall >/dev/null 2>&1 || true; '{}' -config '{}' -service install && '{}' -service start; READY=0; for i in 1 2 3 4 5 6; do if pgrep -x dnscrypt-proxy >/dev/null 2>&1; then READY=1; break; fi; sleep 0.5; done; if [ \"$READY\" -eq 1 ]; then {dns_snippet}; else exit 1; fi",
                    dir_str.replace('\'', "'\\''"),
                    exe_str.replace('\'', "'\\''"),
                    toml_str.replace('\'', "'\\''"),
                    exe_str.replace('\'', "'\\''"),
                );
                crate::zapret::run_macos_admin_script(&shell)
            })
            .await
            .map_err(|e| e.to_string())??;

            return Ok(self.is_installed_and_running());
        }

        #[cfg(target_os = "windows")]
        {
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
                    .stderr(Stdio::null())
                    .creation_flags(CREATE_NO_WINDOW);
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
    }

    pub async fn stop_and_uninstall(&self) -> bool {
        #[cfg(target_os = "windows")]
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

            #[cfg(target_os = "windows")]
            {
                scm_delete_service(DNSCRYPT_SERVICE);
                if exe_path.exists() {
                    run_direct(&exe_path, &["-service", "stop"], &dir);
                    run_direct(&exe_path, &["-service", "uninstall"], &dir);
                }
                kill_process_tree_by_name("dnscrypt-proxy.exe");
            }

            #[cfg(target_os = "linux")]
            {
                let _ = (exe_path, dir);
                let script = format!(
                    "{}\nsystemctl disable --now {unit} 2>/dev/null || true; rm -f /etc/systemd/system/{unit}; systemctl daemon-reload 2>/dev/null || true; pkill -x dnscrypt-proxy 2>/dev/null || true",
                    crate::dns::linux_reset_dhcp_snippet(),
                    unit = LINUX_DNSCRYPT_UNIT
                );
                let _ = crate::zapret::run_linux_privileged(&script);
            }

            #[cfg(target_os = "macos")]
            {
                let _ = dir;
                let dns_reset = crate::dns::macos_set_dns_admin_snippet("Empty");
                let svc_stop = if exe_path.exists() {
                    let exe_str = exe_path.display().to_string();
                    format!(
                        "'{}' -service stop >/dev/null 2>&1 || true; '{}' -service uninstall >/dev/null 2>&1 || true; ",
                        exe_str.replace('\'', "'\\''"),
                        exe_str.replace('\'', "'\\''")
                    )
                } else {
                    String::new()
                };
                let shell = format!(
                    "{dns_reset}; {svc_stop}pkill -x dnscrypt-proxy 2>/dev/null || true"
                );
                if crate::zapret::run_macos_admin_script(&shell).is_err() {
                    kill_process_tree_by_name("dnscrypt-proxy");
                }
            }
        })
        .await
        .ok();

        tokio::time::sleep(Duration::from_millis(400)).await;
        true
    }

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

        warn!("[DNSCrypt Recovery] DNS stuck on 127.0.0.1; attempting recovery...");
        self.ensure_toml_exists(false);
        #[cfg(target_os = "windows")]
        {
            tokio::task::spawn_blocking(|| {
                kill_process_tree_by_name("dnscrypt-proxy.exe");
                std::thread::sleep(Duration::from_millis(500));
                scm_start_service(DNSCRYPT_SERVICE);
            })
            .await
            .ok();
        }
        #[cfg(target_os = "linux")]
        {
            let _ = self.install_and_start().await;
        }
        #[cfg(target_os = "macos")]
        {
            let _ = self.install_and_start().await;
        }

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
        #[cfg(target_os = "windows")]
        let mut cmd = {
            let mut c = Command::new("ping.exe");
            c.args(["-n", "1", "-w", "2000", "8.8.8.8"])
                .creation_flags(CREATE_NO_WINDOW);
            c
        };
        #[cfg(target_os = "linux")]
        let mut cmd = {
            let mut c = Command::new("ping");
            c.args(["-c", "1", "-W", "2", "8.8.8.8"]);
            c
        };
        #[cfg(target_os = "macos")]
        let mut cmd = {
            let mut c = Command::new("ping");
            c.args(["-c", "1", "-t", "2", "8.8.8.8"]);
            c
        };
        cmd.stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    })
    .await
    .unwrap_or(false)
}

#[cfg(windows)]
fn run_direct(exe: &PathBuf, args: &[&str], work_dir: &PathBuf) {
    let mut cmd = Command::new(exe);
    cmd.args(args)
        .current_dir(work_dir)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW);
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
