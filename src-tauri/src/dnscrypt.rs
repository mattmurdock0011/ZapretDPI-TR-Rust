use std::fs;
use std::net::ToSocketAddrs;
#[cfg(windows)]
use std::net::{SocketAddr, TcpStream, UdpSocket};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tracing::{error, info, warn};

use crate::config::ConfigService;
use crate::dns::DnsManager;
#[cfg(windows)]
use crate::service::{
    query_service_running, run_sc, scm_delete_service, scm_is_service_stopped, scm_start_service,
    scm_start_service_result, scm_stop_service,
};
#[cfg(target_os = "linux")]
use crate::service::query_service_running;
use crate::zapret::is_process_running_by_name;
#[cfg(target_os = "windows")]
use crate::zapret::kill_process_tree_by_name;

#[cfg(windows)]
use std::os::windows::process::CommandExt;
#[cfg(windows)]
use crate::zapret::CREATE_NO_WINDOW;

#[cfg(windows)]
const DNSCRYPT_SERVICE: &str = "dnscrypt-proxy";
#[cfg(target_os = "linux")]
const LINUX_DNSCRYPT_UNIT: &str = "zapretdpi-dnscrypt.service";
#[cfg(target_os = "macos")]
pub const MACOS_DNSCRYPT_LABEL: &str = "tr.zapretdpi.dnscrypt";
#[cfg(target_os = "macos")]
pub const MACOS_DNSCRYPT_PLIST: &str = "/Library/LaunchDaemons/tr.zapretdpi.dnscrypt.plist";

#[cfg(windows)]
pub fn is_ipv6_loopback_available() -> bool {
    UdpSocket::bind("[::1]:0").is_ok()
}

#[cfg(windows)]
fn is_local_dns_port_ready() -> bool {
    TcpStream::connect_timeout(
        &SocketAddr::from(([127, 0, 0, 1], 53)),
        Duration::from_millis(200),
    )
    .is_ok()
}

#[cfg(windows)]
fn windows_dnscrypt_binpath_matches(exe: &std::path::Path, toml: &std::path::Path) -> bool {
    let qc = run_sc(&["qc", DNSCRYPT_SERVICE]).to_ascii_lowercase();
    let exe_l = exe.display().to_string().to_ascii_lowercase();
    let toml_l = toml.display().to_string().to_ascii_lowercase();
    qc.contains(&exe_l) && qc.contains(&toml_l)
}

#[derive(Clone)]
pub struct DnscryptManager {
    config: ConfigService,
    dns_manager: DnsManager,
    fallback_proc: Arc<Mutex<Option<Child>>>,
    last_health_check: Arc<Mutex<Option<Instant>>>,
    op_lock: Arc<tokio::sync::Mutex<()>>,
}

impl DnscryptManager {
    pub fn new(config: ConfigService, dns_manager: DnsManager) -> Self {
        let mgr = Self {
            config,
            dns_manager,
            fallback_proc: Arc::new(Mutex::new(None)),
            last_health_check: Arc::new(Mutex::new(None)),
            op_lock: Arc::new(tokio::sync::Mutex::new(())),
        };
        // Always sync dnscrypt-proxy.toml with config.json on startup
        mgr.ensure_toml_exists(true);
        mgr
    }

    pub async fn lock_op(&self) -> tokio::sync::MutexGuard<'_, ()> {
        self.op_lock.lock().await
    }

    pub fn clear_memory_handles(&self) {
        let mut guard = self.fallback_proc.lock().unwrap();
        if let Some(mut child) = guard.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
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
            match raw_input.to_ascii_lowercase().as_str() {
                "adguard" | "adguard-dnscrypt" => "adguard-dnscrypt".to_string(),
                "cloudflare" => "cloudflare".to_string(),
                "quad9" => "quad9".to_string(),
                _ => "google".to_string(),
            }
        };

        let nl = if cfg!(windows) { "\r\n" } else { "\n" };
        let listen = {
            #[cfg(windows)]
            {
                if is_ipv6_loopback_available() {
                    "['127.0.0.1:53', '[::1]:53']"
                } else {
                    "['127.0.0.1:53']"
                }
            }
            #[cfg(not(windows))]
            {
                "['127.0.0.1:53']"
            }
        };
        let log_file_val = if cfg!(target_os = "macos") {
            "/var/log/zapretdpi-dnscrypt.log"
        } else if cfg!(target_os = "linux") {
            "/var/log/zapretdpi-tr/dnscrypt-proxy.log"
        } else {
            "dnscrypt-proxy.log"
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
log_file = '{log_file_val}'{nl}\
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

    pub fn is_installed_and_running_with_sys(&self, sys: Option<&sysinfo::System>) -> bool {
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

        match sys {
            Some(s) => crate::zapret::is_process_running_in_system(s, "dnscrypt-proxy"),
            None => is_process_running_by_name("dnscrypt-proxy"),
        }
    }

    pub fn is_installed_and_running(&self) -> bool {
        self.is_installed_and_running_with_sys(None)
    }

    pub async fn change_server(&self, server_name: String) -> Result<(), String> {
        let guard = self.op_lock.lock().await;
        self.change_server_locked(&guard, server_name).await
    }

    pub async fn change_server_locked(
        &self,
        _guard: &tokio::sync::MutexGuard<'_, ()>,
        server_name: String,
    ) -> Result<(), String> {
        let trimmed = server_name.trim().to_string();
        let lower = trimmed.to_ascii_lowercase();
        let valid_builtin = matches!(
            lower.as_str(),
            "google" | "cloudflare" | "quad9" | "adguard" | "adguard-dnscrypt"
        );
        let valid_stamp = lower.starts_with("sdns://")
            && trimmed.len() > 14
            && trimmed[7..]
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '='));
        if !valid_builtin && !valid_stamp {
            return Err(format!(
                "INVALID_DNSCRYPT_SERVER: Use Google, Cloudflare, Quad9, AdGuard-DNSCrypt, or a valid sdns:// stamp (got '{trimmed}')."
            ));
        }

        let mut conf = self.config.load_config();
        let prev_server = conf.dnscrypt_server.clone();
        conf.dnscrypt_server = trimmed.clone();
        self.config.save_config(&conf)?;
        self.ensure_toml_exists(true);

        if self.is_installed_and_running() {
            info!("Switching DNSCrypt upstream to '{}', restarting...", server_name);

            #[cfg(target_os = "linux")]
            {
                use crate::zapret::{run_linux_privileged, shell_quote_posix};
                let toml_q = shell_quote_posix(&self.toml_path().display().to_string());
                let unit = LINUX_DNSCRYPT_UNIT;
                // Atomic single-prompt config switch + in-script rollback (zero second prompt on auth cancel or bad stamp).
                let script = format!(
                    "set -e; \
                     if [ -f /opt/zapretdpi-tr/dnscrypt-proxy/dnscrypt-proxy.toml ]; then \
                       cp -f /opt/zapretdpi-tr/dnscrypt-proxy/dnscrypt-proxy.toml /opt/zapretdpi-tr/dnscrypt-proxy/dnscrypt-proxy.toml.bak; \
                     fi; \
                     install -m 0644 -o root -g root {toml_q} /opt/zapretdpi-tr/dnscrypt-proxy/dnscrypt-proxy.toml; \
                     command -v restorecon >/dev/null 2>&1 && restorecon -RF /opt/zapretdpi-tr/dnscrypt-proxy 2>/dev/null || true; \
                     systemctl reset-failed {unit} 2>/dev/null || true; \
                     systemctl restart {unit} 2>/dev/null || true; \
                     READY=0; for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16; do \
                       if systemctl is-active --quiet {unit} && grep -qE ' 0100007F:0035 [0-9A-Fa-f:]+ 0A ' /proc/net/tcp 2>/dev/null; then READY=1; break; fi; \
                       sleep 0.3; \
                     done; \
                     if [ \"$READY\" -ne 1 ]; then \
                       if [ -f /opt/zapretdpi-tr/dnscrypt-proxy/dnscrypt-proxy.toml.bak ]; then \
                         mv -f /opt/zapretdpi-tr/dnscrypt-proxy/dnscrypt-proxy.toml.bak /opt/zapretdpi-tr/dnscrypt-proxy/dnscrypt-proxy.toml; \
                         systemctl reset-failed {unit} 2>/dev/null || true; \
                         systemctl restart {unit} 2>/dev/null || true; \
                       fi; \
                       echo 'DNSCRYPT_RESTART_FAILED: New upstream failed to bind 127.0.0.1:53; restored previous server.' >&2; \
                       exit 42; \
                     fi; \
                     rm -f /opt/zapretdpi-tr/dnscrypt-proxy/dnscrypt-proxy.toml.bak"
                );
                let res = tokio::task::spawn_blocking(move || run_linux_privileged(&script))
                    .await
                    .map_err(|e| e.to_string())?;
                if let Err(err) = res {
                    warn!("Linux DNSCrypt switch to '{}' failed ({}); restoring local config to '{}'.", trimmed, err, prev_server);
                    let mut rollback_conf = self.config.load_config();
                    rollback_conf.dnscrypt_server = prev_server;
                    let _ = self.config.save_config(&rollback_conf);
                    self.ensure_toml_exists(true);
                    return Err(err);
                }
                return Ok(());
            }

            #[cfg(target_os = "macos")]
            {
                let toml_str = self.toml_path().display().to_string().replace('\'', "'\\''");
                let root_dir = "/Library/Application Support/ZapretDPI-TR/dnscrypt-proxy";
                // Atomic single-prompt config switch + in-script rollback (zero second prompt on auth cancel or bad stamp).
                let shell = format!(
                    "set -e; \
                     if [ -f '{root_dir}/dnscrypt-proxy.toml' ]; then \
                       cp -f '{root_dir}/dnscrypt-proxy.toml' '{root_dir}/dnscrypt-proxy.toml.bak'; \
                     fi; \
                     install -m 0644 -o root -g wheel '{toml_str}' '{root_dir}/dnscrypt-proxy.toml'; \
                     (launchctl kickstart -k system/{MACOS_DNSCRYPT_LABEL} >/dev/null 2>&1 || (launchctl bootout system '{MACOS_DNSCRYPT_PLIST}' >/dev/null 2>&1 || true; launchctl bootstrap system '{MACOS_DNSCRYPT_PLIST}' 2>/dev/null || launchctl load -w '{MACOS_DNSCRYPT_PLIST}')) || true; \
                     READY=0; for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16; do \
                       if pgrep -x dnscrypt-proxy >/dev/null 2>&1 && nc -z -G 1 127.0.0.1 53 >/dev/null 2>&1; then READY=1; break; fi; \
                       sleep 0.3; \
                     done; \
                     if [ \"$READY\" -ne 1 ]; then \
                       if [ -f '{root_dir}/dnscrypt-proxy.toml.bak' ]; then \
                         mv -f '{root_dir}/dnscrypt-proxy.toml.bak' '{root_dir}/dnscrypt-proxy.toml'; \
                         (launchctl kickstart -k system/{MACOS_DNSCRYPT_LABEL} >/dev/null 2>&1 || (launchctl bootout system '{MACOS_DNSCRYPT_PLIST}' >/dev/null 2>&1 || true; launchctl bootstrap system '{MACOS_DNSCRYPT_PLIST}' 2>/dev/null || launchctl load -w '{MACOS_DNSCRYPT_PLIST}')) || true; \
                       fi; \
                       echo 'DNSCRYPT_RESTART_FAILED: New upstream failed to bind 127.0.0.1:53; restored previous server.' >&2; \
                       exit 42; \
                     fi; \
                     rm -f '{root_dir}/dnscrypt-proxy.toml.bak'"
                );
                let res = tokio::task::spawn_blocking(move || crate::zapret::run_macos_admin_script(&shell))
                    .await
                    .map_err(|e| e.to_string())?;
                if let Err(err) = res {
                    warn!("macOS DNSCrypt switch to '{}' failed ({}); restoring local config to '{}'.", trimmed, err, prev_server);
                    let mut rollback_conf = self.config.load_config();
                    rollback_conf.dnscrypt_server = prev_server;
                    let _ = self.config.save_config(&rollback_conf);
                    self.ensure_toml_exists(true);
                    return Err(err);
                }
                return Ok(());
            }

            #[cfg(target_os = "windows")]
            {
                // Capture whether Windows runs via SCM service or fallback child BEFORE the first restart,
                // checking that SCM is actually RUNNING (.1) and no live fallback child owns port 53.
                let has_fallback = {
                    let mut guard = self.fallback_proc.lock().unwrap();
                    guard
                        .as_mut()
                        .is_some_and(|c| matches!(c.try_wait(), Ok(None)))
                };
                let use_service = !has_fallback && query_service_running(DNSCRYPT_SERVICE).1;
                let restart_windows = |via_service: bool| async move {
                    {
                        let mut guard = self.fallback_proc.lock().unwrap();
                        if let Some(mut child) = guard.take() {
                            let _ = child.kill();
                            let _ = child.wait();
                        }
                    }

                    if via_service {
                        let started_ok = tokio::task::spawn_blocking(|| {
                            let wait_until_stopped = || {
                                scm_stop_service(DNSCRYPT_SERVICE);
                                // Wait for SCM state == ServiceState::Stopped (NOT merely !Running, which treats StopPending as stopped!)
                                for _ in 0..24 {
                                    if scm_is_service_stopped(DNSCRYPT_SERVICE)
                                        && !is_process_running_by_name("dnscrypt-proxy")
                                    {
                                        return;
                                    }
                                    std::thread::sleep(Duration::from_millis(150));
                                }
                                if is_process_running_by_name("dnscrypt-proxy") {
                                    kill_process_tree_by_name("dnscrypt-proxy.exe");
                                }
                                for _ in 0..16 {
                                    if scm_is_service_stopped(DNSCRYPT_SERVICE) {
                                        return;
                                    }
                                    std::thread::sleep(Duration::from_millis(150));
                                }
                            };
                            wait_until_stopped();
                            if !scm_is_service_stopped(DNSCRYPT_SERVICE) {
                                // Handle SCM auto-recovery firing right after a prior crash before rollback wrote the old config.
                                wait_until_stopped();
                            }
                            scm_start_service_result(DNSCRYPT_SERVICE).is_ok()
                        })
                        .await
                        .unwrap_or(false);
                        if !started_ok {
                            return false;
                        }
                    } else {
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
                    }

                    for _ in 0..16 {
                        let ready = self.is_installed_and_running()
                            && tokio::task::spawn_blocking(is_local_dns_port_ready)
                                .await
                                .unwrap_or(false);
                        if ready {
                            return true;
                        }
                        tokio::time::sleep(Duration::from_millis(250)).await;
                    }
                    false
                };

                if !restart_windows(use_service).await {
                    warn!("DNSCrypt switch to '{}' failed to bind port 53; rolling back to '{}'.", trimmed, prev_server);
                    let mut rollback_conf = self.config.load_config();
                    rollback_conf.dnscrypt_server = prev_server;
                    let _ = self.config.save_config(&rollback_conf);
                    self.ensure_toml_exists(true);
                    if restart_windows(use_service).await {
                        return Err("DNSCRYPT_RESTART_FAILED: New upstream failed to bind 127.0.0.1:53; restored previous server.".to_string());
                    }
                    warn!("DNSCrypt rollback also failed to bind port 53; falling back to Google DNS to preserve internet.");
                    let _ = self.dns_manager.set_google_dns().await;
                    return Err("DNSCRYPT_RESTART_FAILED: DNSCrypt failed to restart; switched DNS to Google DNS to preserve connectivity.".to_string());
                }
            }
        }
        Ok(())
    }

    pub async fn install_and_start(&self) -> Result<bool, String> {
        let _op = self.op_lock.lock().await;
        self.install_and_start_inner().await
    }

    async fn install_and_start_inner(&self) -> Result<bool, String> {
        let exe_path = self.config.dnscrypt_exe_path();
        let cfg_sync = self.config.clone();
        let req = exe_path.clone();
        tokio::task::spawn_blocking(move || cfg_sync.ensure_runtime_file_if_needed(&req))
            .await
            .ok();
        self.ensure_toml_exists(true);
        let dir = self.config.dnscrypt_dir();
        let toml = self.toml_path();

        if !exe_path.exists() {
            return Err(format!("DNSCrypt executable not found: {}", exe_path.display()));
        }

        #[cfg(target_os = "linux")]
        {
            use crate::zapret::{run_linux_privileged, shell_quote_posix};
            let _ = dir;
            let unit_tmp = self.config.runtime_dir.join(LINUX_DNSCRYPT_UNIT);
            let unit = "[Unit]\nDescription=ZapretDPI-TR DNSCrypt Encrypted DNS\nAfter=network-online.target\nWants=network-online.target\n\n[Service]\nType=simple\nWorkingDirectory=/opt/zapretdpi-tr/dnscrypt-proxy\nExecStart=/opt/zapretdpi-tr/dnscrypt-proxy/dnscrypt-proxy -config /opt/zapretdpi-tr/dnscrypt-proxy/dnscrypt-proxy.toml\nRestart=on-failure\nRestartSec=5\n\n[Install]\nWantedBy=multi-user.target\n";
            fs::write(&unit_tmp, unit).map_err(|e| e.to_string())?;
            let dns_snippet = crate::dns::linux_set_dns_snippet(&["127.0.0.1"]);
            // Verify BOTH systemd active state AND 127.0.0.1:53 TCP LISTEN (/proc/net/tcp: 0100007F:0035 state 0A)
            // before switching system DNS to 127.0.0.1.
            let script = format!(
                "set -e; install -d -m 0755 -o root -g root /opt/zapretdpi-tr/dnscrypt-proxy /var/log/zapretdpi-tr; \
                 install -m 0755 -o root -g root {exe} /opt/zapretdpi-tr/dnscrypt-proxy/dnscrypt-proxy; \
                 install -m 0644 -o root -g root {toml} /opt/zapretdpi-tr/dnscrypt-proxy/dnscrypt-proxy.toml; \
                 install -m 0644 -o root -g root {tmp} /etc/systemd/system/{unit}; \
                 command -v restorecon >/dev/null 2>&1 && restorecon -RF /opt/zapretdpi-tr/dnscrypt-proxy /var/log/zapretdpi-tr /etc/systemd/system/{unit} 2>/dev/null || true; \
                 systemctl daemon-reload; systemctl reset-failed {unit} 2>/dev/null || true; systemctl restart {unit} 2>/dev/null || true; \
                 READY=0; for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16; do \
                   if systemctl is-active --quiet {unit} && grep -qE ' 0100007F:0035 [0-9A-Fa-f:]+ 0A ' /proc/net/tcp 2>/dev/null; then READY=1; break; fi; \
                   sleep 0.3; \
                 done; \
                 if [ \"$READY\" -eq 1 ]; then systemctl enable {unit} 2>/dev/null || true; {dns_snippet} else \
                   systemctl disable --now {unit} 2>/dev/null || true; \
                   rm -f /etc/systemd/system/{unit}; \
                   systemctl daemon-reload 2>/dev/null || true; \
                   exit 1; \
                 fi",
                exe = shell_quote_posix(&exe_path.display().to_string()),
                toml = shell_quote_posix(&toml.display().to_string()),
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
            let _ = dir;
            let root_dir = "/Library/Application Support/ZapretDPI-TR/dnscrypt-proxy";
            let plist_tmp = self.config.runtime_dir.join("tr.zapretdpi.dnscrypt.plist");
            let plist_xml = format!(
                r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>{MACOS_DNSCRYPT_LABEL}</string>
    <key>ProgramArguments</key>
    <array>
        <string>{root_dir}/dnscrypt-proxy</string>
        <string>-config</string>
        <string>{root_dir}/dnscrypt-proxy.toml</string>
    </array>
    <key>WorkingDirectory</key>
    <string>{root_dir}</string>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>StandardOutPath</key>
    <string>/var/log/zapretdpi-dnscrypt.log</string>
    <key>StandardErrorPath</key>
    <string>/var/log/zapretdpi-dnscrypt.log</string>
</dict>
</plist>
"#
            );
            fs::write(&plist_tmp, plist_xml).map_err(|e| e.to_string())?;

            let exe_str = exe_path.display().to_string();
            let toml_str = toml.display().to_string();
            let plist_tmp_str = plist_tmp.display().to_string();
            tokio::task::spawn_blocking(move || {
                let dns_snippet = crate::dns::macos_set_dns_admin_snippet("127.0.0.1");
                // Write our own LaunchDaemon plist directly (avoids kardianos/service "Init already exists" errors)
                // and verify 127.0.0.1:53 is accepting connections before switching macOS DNS.
                let shell = format!(
                    "set -e; install -d -m 0755 -o root -g wheel '{root_dir}'; \
                     launchctl bootout system '{MACOS_DNSCRYPT_PLIST}' >/dev/null 2>&1 || true; \
                     launchctl bootout system /Library/LaunchDaemons/dnscrypt-proxy.plist >/dev/null 2>&1 || true; \
                     rm -f '{MACOS_DNSCRYPT_PLIST}' /Library/LaunchDaemons/dnscrypt-proxy.plist; \
                     pkill -x dnscrypt-proxy >/dev/null 2>&1 || true; \
                     install -m 0755 -o root -g wheel '{}' '{root_dir}/dnscrypt-proxy'; \
                     install -m 0644 -o root -g wheel '{}' '{root_dir}/dnscrypt-proxy.toml'; \
                     install -m 0644 -o root -g wheel '{}' '{MACOS_DNSCRYPT_PLIST}'; \
                     (launchctl bootstrap system '{MACOS_DNSCRYPT_PLIST}' 2>/dev/null || launchctl load -w '{MACOS_DNSCRYPT_PLIST}') || true; \
                     READY=0; for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16; do \
                       if pgrep -x dnscrypt-proxy >/dev/null 2>&1 && nc -z -G 1 127.0.0.1 53 >/dev/null 2>&1; then READY=1; break; fi; \
                       sleep 0.3; \
                     done; \
                     if [ \"$READY\" -eq 1 ]; then {dns_snippet}; else \
                       launchctl bootout system '{MACOS_DNSCRYPT_PLIST}' >/dev/null 2>&1 || true; \
                       rm -f '{MACOS_DNSCRYPT_PLIST}'; \
                       pkill -x dnscrypt-proxy >/dev/null 2>&1 || true; \
                       exit 1; \
                     fi",
                    exe_str.replace('\'', "'\\''"),
                    toml_str.replace('\'', "'\\''"),
                    plist_tmp_str.replace('\'', "'\\''"),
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

                // Verify any pre-existing dnscrypt-proxy SCM service points to our exact binary & config;
                // if it points elsewhere (stale install), recreate it cleanly.
                if query_service_running(DNSCRYPT_SERVICE).0 {
                    if windows_dnscrypt_binpath_matches(&exe_bg, &toml_bg) {
                        scm_start_service(DNSCRYPT_SERVICE);
                        std::thread::sleep(Duration::from_millis(500));
                    } else {
                        warn!("Existing dnscrypt-proxy service binPath does not match ZapretDPI-TR; recreating.");
                        scm_delete_service(DNSCRYPT_SERVICE);
                        std::thread::sleep(Duration::from_millis(400));
                    }
                }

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

            // Verify dnscrypt-proxy is running AND actually accepting connections on 127.0.0.1:53
            // before switching Windows DNS to 127.0.0.1.
            for _ in 0..20 {
                let ready = self.is_installed_and_running()
                    && tokio::task::spawn_blocking(is_local_dns_port_ready)
                        .await
                        .unwrap_or(false);
                if ready {
                    if let Err(err) = self.dns_manager.set_localhost_dns().await {
                        warn!(
                            "Failed to switch Windows DNS to 127.0.0.1 ({}); cleaning up dnscrypt-proxy.",
                            err
                        );
                        self.clear_memory_handles();
                        tokio::task::spawn_blocking(|| {
                            scm_stop_service(DNSCRYPT_SERVICE);
                            scm_delete_service(DNSCRYPT_SERVICE);
                            kill_process_tree_by_name("dnscrypt-proxy.exe");
                        })
                        .await
                        .ok();
                        return Err(format!("Failed to set system DNS to 127.0.0.1: {err}"));
                    }
                    return Ok(true);
                }
                tokio::time::sleep(Duration::from_millis(250)).await;
            }
            warn!("dnscrypt-proxy did not bind 127.0.0.1:53 within 5 seconds; cleaning up failed service and keeping existing DNS.");
            self.clear_memory_handles();
            tokio::task::spawn_blocking(|| {
                scm_delete_service(DNSCRYPT_SERVICE);
                kill_process_tree_by_name("dnscrypt-proxy.exe");
            })
            .await
            .ok();
            Ok(false)
        }
    }

    pub async fn stop_and_uninstall(&self) -> Result<bool, String> {
        let _op = self.op_lock.lock().await;
        #[cfg(target_os = "windows")]
        let _ = self.dns_manager.reset_to_dhcp().await;

        let fallback = {
            let mut guard = self.fallback_proc.lock().unwrap();
            guard.take()
        };

        let exe_path = self.config.dnscrypt_exe_path();
        let dir = self.config.dnscrypt_dir();

        let res: Result<(), String> = tokio::task::spawn_blocking(move || {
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
                Ok(())
            }

            #[cfg(target_os = "linux")]
            {
                let _ = (exe_path, dir);
                let script = format!(
                    "{}\nsystemctl disable --now {unit} 2>/dev/null || true; rm -f /etc/systemd/system/{unit}; rm -rf /opt/zapretdpi-tr/dnscrypt-proxy; systemctl daemon-reload 2>/dev/null || true; pkill -x dnscrypt-proxy 2>/dev/null || true",
                    crate::dns::linux_reset_dhcp_snippet(),
                    unit = LINUX_DNSCRYPT_UNIT
                );
                crate::zapret::run_linux_privileged(&script).map(|_| ())
            }

            #[cfg(target_os = "macos")]
            {
                let _ = dir;
                let dns_reset = crate::dns::macos_set_dns_admin_snippet("Empty");
                let root_exe = "/Library/Application Support/ZapretDPI-TR/dnscrypt-proxy/dnscrypt-proxy";
                let exe_str = exe_path.display().to_string();
                let shell = format!(
                    "{dns_reset}; \
                     launchctl bootout system '{MACOS_DNSCRYPT_PLIST}' >/dev/null 2>&1 || true; \
                     launchctl bootout system /Library/LaunchDaemons/dnscrypt-proxy.plist >/dev/null 2>&1 || true; \
                     '{root_exe}' -service stop >/dev/null 2>&1 || true; \
                     '{root_exe}' -service uninstall >/dev/null 2>&1 || true; \
                     '{}' -service stop >/dev/null 2>&1 || true; \
                     '{}' -service uninstall >/dev/null 2>&1 || true; \
                     rm -f '{MACOS_DNSCRYPT_PLIST}' /Library/LaunchDaemons/dnscrypt-proxy.plist 2>/dev/null || true; \
                     rm -rf '/Library/Application Support/ZapretDPI-TR/dnscrypt-proxy' 2>/dev/null || true; \
                     pkill -x dnscrypt-proxy 2>/dev/null || true",
                    exe_str.replace('\'', "'\\''"),
                    exe_str.replace('\'', "'\\''")
                );
                crate::zapret::run_macos_admin_script(&shell)
            }
        })
        .await
        .map_err(|e| e.to_string())?;

        res?;
        tokio::time::sleep(Duration::from_millis(400)).await;
        Ok(true)
    }

    pub async fn check_and_recover_dns(&self) -> bool {
        let Ok(_op) = self.op_lock.try_lock() else {
            return false;
        };
        let this = self.clone();
        let summary = tokio::task::spawn_blocking(move || {
            let running = this.is_installed_and_running();
            this.dns_manager.get_current_dns_summary(running).0
        })
        .await
        .unwrap_or_default();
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

        // On Linux (non-root) and macOS, never pop unsolicited password prompts from background timers;
        // let the UI warn the user instead.
        #[cfg(target_os = "macos")]
        {
            warn!("[DNSCrypt Recovery] macOS DNS stuck on 127.0.0.1; skipping interactive admin prompt in background.");
            false
        }
        #[cfg(not(target_os = "macos"))]
        {
            #[cfg(target_os = "linux")]
            if !crate::config::is_unix_root() {
                warn!("[DNSCrypt Recovery] Linux DNS stuck on 127.0.0.1 (non-root); skipping interactive pkexec in background.");
                return false;
            }

            warn!("[DNSCrypt Recovery] DNS stuck on 127.0.0.1; attempting recovery...");
            self.ensure_toml_exists(true);
            #[cfg(target_os = "windows")]
            {
                self.clear_memory_handles();
                let exe_path = self.config.dnscrypt_exe_path();
                let dir = self.config.dnscrypt_dir();
                let toml = self.toml_path();
                let svc_installed = tokio::task::spawn_blocking(|| {
                    let installed = query_service_running(DNSCRYPT_SERVICE).0;
                    if installed {
                        scm_stop_service(DNSCRYPT_SERVICE);
                        for _ in 0..24 {
                            if scm_is_service_stopped(DNSCRYPT_SERVICE)
                                && !is_process_running_by_name("dnscrypt-proxy")
                            {
                                break;
                            }
                            std::thread::sleep(Duration::from_millis(150));
                        }
                        if is_process_running_by_name("dnscrypt-proxy") {
                            kill_process_tree_by_name("dnscrypt-proxy.exe");
                        }
                        for _ in 0..16 {
                            if scm_is_service_stopped(DNSCRYPT_SERVICE) {
                                break;
                            }
                            std::thread::sleep(Duration::from_millis(150));
                        }
                        scm_start_service(DNSCRYPT_SERVICE);
                    } else {
                        kill_process_tree_by_name("dnscrypt-proxy.exe");
                    }
                    installed
                })
                .await
                .unwrap_or(false);

                if !svc_installed && exe_path.exists() {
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
            }
            #[cfg(target_os = "linux")]
            {
                let _ = self.install_and_start_inner().await;
            }

            tokio::time::sleep(Duration::from_secs(3)).await;
            if test_dns_resolution().await {
                info!("[DNSCrypt Recovery] Restart succeeded.");
                return false;
            }

            warn!("[DNSCrypt Recovery] Falling back to Google DNS.");
            match self.dns_manager.set_google_dns().await {
                Ok(()) => true,
                Err(err) => {
                    warn!("[DNSCrypt Recovery] Failed to switch DNS to Google DNS: {}", err);
                    false
                }
            }
        }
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
