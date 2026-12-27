use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64};
#[cfg(target_os = "linux")]
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use sysinfo::System;
use tracing::{error, info, warn};

use crate::config::{ConfigFileKind, ConfigService};
use crate::models::FilterMode;
#[cfg(windows)]
use crate::service::{scm_delete_service, scm_stop_service};

#[cfg(windows)]
use std::os::windows::process::CommandExt;

#[cfg(windows)]
pub const CREATE_NO_WINDOW: u32 = 0x0800_0000;

#[cfg(target_os = "macos")]
pub const MACOS_SOCKS_PORT: u16 = 1080;

pub fn is_process_running_by_name(stem: &str) -> bool {
    let Ok(mut sys) = System::new() else {
        return false;
    };
    sys.refresh_processes(sysinfo::ProcessesToUpdate::All, true);
    let target = stem.to_ascii_lowercase();
    let target_exe = format!("{target}.exe");
    sys.processes().values().any(|p| {
        let name = p.name().to_string_lossy().to_ascii_lowercase();
        name == target || name == target_exe
    })
}

pub fn kill_process_tree_by_name(exe_name: &str) {
    #[cfg(windows)]
    {
        let mut cmd = Command::new("taskkill.exe");
        cmd.args(["/F", "/IM", exe_name, "/T"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW);
        let _ = cmd.status();
    }
    #[cfg(not(windows))]
    {
        let stem = exe_name.trim_end_matches(".exe");
        let _ = Command::new("pkill")
            .args(["-TERM", "-x", stem])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        std::thread::sleep(Duration::from_millis(200));
        let _ = Command::new("pkill")
            .args(["-KILL", "-x", stem])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

pub fn kill_process_tree_by_pid(pid: u32) {
    #[cfg(windows)]
    {
        let mut cmd = Command::new("taskkill.exe");
        cmd.args(["/F", "/T", "/PID", &pid.to_string()])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW);
        let _ = cmd.status();
    }
    #[cfg(not(windows))]
    {
        let pid_str = pid.to_string();
        let _ = Command::new("kill")
            .args(["-TERM", &pid_str])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        std::thread::sleep(Duration::from_millis(150));
        let _ = Command::new("kill")
            .args(["-KILL", &pid_str])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

/// Removes stale WinDivert driver registrations left behind by uninstalled/other DPI tools.
pub fn cleanup_stale_windivert_drivers() {
    #[cfg(windows)]
    {
        if is_process_running_by_name("winws2") {
            return;
        }
        for drv in ["WinDivert", "WinDivert14", "monkey"] {
            scm_stop_service(drv);
            scm_delete_service(drv);
        }
    }
}

/// Executes a root shell script on Linux (directly if root, or via graphical `pkexec`).
#[cfg(target_os = "linux")]
pub fn run_linux_privileged(script: &str) -> Result<String, String> {
    let output = if crate::config::is_unix_root() {
        Command::new("sh").args(["-c", script]).output()
    } else {
        Command::new("pkexec").args(["sh", "-c", script]).output()
    }
    .map_err(|e| format!("Failed to invoke root shell (install polkit/pkexec): {e}"))?;

    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout).trim(),
        String::from_utf8_lossy(&output.stderr).trim()
    )
    .trim()
    .to_string();

    if output.status.success() {
        Ok(combined)
    } else {
        Err(if combined.is_empty() {
            format!("Root command exited with {:?}", output.status.code())
        } else {
            combined
        })
    }
}

#[cfg(target_os = "linux")]
pub fn shell_quote_posix(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\"'\"'"))
}

#[cfg(target_os = "linux")]
pub const LINUX_ROOT_LOG_PATH: &str = "/var/log/zapretdpi-tr/nfqws2.log";
#[cfg(target_os = "linux")]
pub const LINUX_ROOT_PID_PATH: &str = "/run/zapretdpi-tr/nfqws2.pid";

#[cfg(target_os = "linux")]
pub fn linux_iptables_cleanup_snippet() -> &'static str {
    concat!(
        "while iptables -w 5 -t mangle -D OUTPUT -j ZAPRET_DPI 2>/dev/null; do :; done; ",
        "iptables -w 5 -t mangle -F ZAPRET_DPI 2>/dev/null || true; ",
        "iptables -w 5 -t mangle -X ZAPRET_DPI 2>/dev/null || true; ",
        "while ip6tables -w 5 -t mangle -D OUTPUT -j ZAPRET_DPI 2>/dev/null; do :; done; ",
        "ip6tables -w 5 -t mangle -F ZAPRET_DPI 2>/dev/null || true; ",
        "ip6tables -w 5 -t mangle -X ZAPRET_DPI 2>/dev/null || true; "
    )
}

#[cfg(target_os = "linux")]
pub fn linux_iptables_setup_snippet() -> &'static str {
    // IPv4 is mandatory (fails cleanly so caller rolls back); IPv6 is best-effort for ipv6.disable=1 hosts.
    // Avoids xt_multiport dependency and covers WireGuard UDP 51820 (ProtonVPN) + QUIC 443 + Discord 50000:65535.
    concat!(
        "iptables -w 5 -t mangle -N ZAPRET_DPI 2>/dev/null || true; ",
        "iptables -w 5 -t mangle -F ZAPRET_DPI; ",
        "iptables -w 5 -t mangle -A ZAPRET_DPI -m mark --mark 0x40000000/0x40000000 -j RETURN; ",
        "iptables -w 5 -t mangle -A ZAPRET_DPI -o lo -j RETURN; ",
        "(iptables -w 5 -t mangle -A ZAPRET_DPI -p tcp --dport 80 -m connbytes --connbytes 1:15 --connbytes-mode packets --connbytes-dir original -j NFQUEUE --queue-num 200 --queue-bypass 2>/dev/null || iptables -w 5 -t mangle -A ZAPRET_DPI -p tcp --dport 80 -j NFQUEUE --queue-num 200 --queue-bypass); ",
        "(iptables -w 5 -t mangle -A ZAPRET_DPI -p tcp --dport 443 -m connbytes --connbytes 1:15 --connbytes-mode packets --connbytes-dir original -j NFQUEUE --queue-num 200 --queue-bypass 2>/dev/null || iptables -w 5 -t mangle -A ZAPRET_DPI -p tcp --dport 443 -j NFQUEUE --queue-num 200 --queue-bypass); ",
        "(iptables -w 5 -t mangle -A ZAPRET_DPI -p udp --dport 443 -m connbytes --connbytes 1:10 --connbytes-mode packets --connbytes-dir original -j NFQUEUE --queue-num 200 --queue-bypass 2>/dev/null || iptables -w 5 -t mangle -A ZAPRET_DPI -p udp --dport 443 -j NFQUEUE --queue-num 200 --queue-bypass); ",
        "(iptables -w 5 -t mangle -A ZAPRET_DPI -p udp --dport 51820 -m connbytes --connbytes 1:10 --connbytes-mode packets --connbytes-dir original -j NFQUEUE --queue-num 200 --queue-bypass 2>/dev/null || iptables -w 5 -t mangle -A ZAPRET_DPI -p udp --dport 51820 -j NFQUEUE --queue-num 200 --queue-bypass); ",
        "(iptables -w 5 -t mangle -A ZAPRET_DPI -p udp --dport 50000:65535 -m connbytes --connbytes 1:10 --connbytes-mode packets --connbytes-dir original -j NFQUEUE --queue-num 200 --queue-bypass 2>/dev/null || iptables -w 5 -t mangle -A ZAPRET_DPI -p udp --dport 50000:65535 -j NFQUEUE --queue-num 200 --queue-bypass); ",
        "iptables -w 5 -t mangle -I OUTPUT 1 -j ZAPRET_DPI; ",
        "if command -v ip6tables >/dev/null 2>&1 && ip6tables -w 5 -t mangle -L -n >/dev/null 2>&1; then ",
        "ip6tables -w 5 -t mangle -N ZAPRET_DPI 2>/dev/null || true; ",
        "ip6tables -w 5 -t mangle -F ZAPRET_DPI 2>/dev/null || true; ",
        "ip6tables -w 5 -t mangle -A ZAPRET_DPI -m mark --mark 0x40000000/0x40000000 -j RETURN 2>/dev/null || true; ",
        "ip6tables -w 5 -t mangle -A ZAPRET_DPI -o lo -j RETURN 2>/dev/null || true; ",
        "(ip6tables -w 5 -t mangle -A ZAPRET_DPI -p tcp --dport 80 -m connbytes --connbytes 1:15 --connbytes-mode packets --connbytes-dir original -j NFQUEUE --queue-num 200 --queue-bypass 2>/dev/null || ip6tables -w 5 -t mangle -A ZAPRET_DPI -p tcp --dport 80 -j NFQUEUE --queue-num 200 --queue-bypass 2>/dev/null || true); ",
        "(ip6tables -w 5 -t mangle -A ZAPRET_DPI -p tcp --dport 443 -m connbytes --connbytes 1:15 --connbytes-mode packets --connbytes-dir original -j NFQUEUE --queue-num 200 --queue-bypass 2>/dev/null || ip6tables -w 5 -t mangle -A ZAPRET_DPI -p tcp --dport 443 -j NFQUEUE --queue-num 200 --queue-bypass 2>/dev/null || true); ",
        "(ip6tables -w 5 -t mangle -A ZAPRET_DPI -p udp --dport 443 -m connbytes --connbytes 1:10 --connbytes-mode packets --connbytes-dir original -j NFQUEUE --queue-num 200 --queue-bypass 2>/dev/null || ip6tables -w 5 -t mangle -A ZAPRET_DPI -p udp --dport 443 -j NFQUEUE --queue-num 200 --queue-bypass 2>/dev/null || true); ",
        "(ip6tables -w 5 -t mangle -A ZAPRET_DPI -p udp --dport 51820 -m connbytes --connbytes 1:10 --connbytes-mode packets --connbytes-dir original -j NFQUEUE --queue-num 200 --queue-bypass 2>/dev/null || ip6tables -w 5 -t mangle -A ZAPRET_DPI -p udp --dport 51820 -j NFQUEUE --queue-num 200 --queue-bypass 2>/dev/null || true); ",
        "(ip6tables -w 5 -t mangle -A ZAPRET_DPI -p udp --dport 50000:65535 -m connbytes --connbytes 1:10 --connbytes-mode packets --connbytes-dir original -j NFQUEUE --queue-num 200 --queue-bypass 2>/dev/null || ip6tables -w 5 -t mangle -A ZAPRET_DPI -p udp --dport 50000:65535 -j NFQUEUE --queue-num 200 --queue-bypass 2>/dev/null || true); ",
        "ip6tables -w 5 -t mangle -I OUTPUT 1 -j ZAPRET_DPI 2>/dev/null || true; ",
        "fi; "
    )
}

#[cfg(target_os = "macos")]
pub fn run_macos_admin_script(shell_cmd: &str) -> Result<(), String> {
    let escaped = shell_cmd.replace('\\', "\\\\").replace('"', "\\\"");
    let apple = format!("do shell script \"{escaped}\" with administrator privileges");
    let out = Command::new("osascript")
        .args(["-e", &apple])
        .output()
        .map_err(|e| format!("osascript failed: {e}"))?;
    if out.status.success() {
        Ok(())
    } else {
        let msg = String::from_utf8_lossy(&out.stderr).trim().to_string();
        Err(if msg.is_empty() {
            "macOS administrator authorization failed or cancelled.".to_string()
        } else {
            msg
        })
    }
}

#[cfg(target_os = "macos")]
pub fn list_macos_network_services() -> Vec<String> {
    let Ok(out) = Command::new("networksetup")
        .arg("-listallnetworkservices")
        .output()
    else {
        return Vec::new();
    };
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .skip(1) // Header line ("An asterisk (*) denotes...")
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('*'))
        .map(String::from)
        .collect()
}

#[cfg(target_os = "macos")]
pub fn set_macos_socks_proxy(enabled: bool, port: u16) -> Result<(), String> {
    let services = list_macos_network_services();
    if services.is_empty() {
        return Ok(());
    }
    let mut direct_cmds = vec!["FAIL=0".to_string()];
    let mut admin_cmds = vec!["OK=0".to_string()];
    for svc in &services {
        let q = format!("'{}'", svc.replace('\'', "'\\''"));
        if enabled {
            direct_cmds.push(format!(
                "(networksetup -setsocksfirewallproxy {q} 127.0.0.1 {port} && networksetup -setsocksfirewallproxystate {q} on) || FAIL=1"
            ));
            admin_cmds.push(format!(
                "(networksetup -setsocksfirewallproxy {q} 127.0.0.1 {port} && networksetup -setsocksfirewallproxystate {q} on && OK=1) || true"
            ));
        } else {
            direct_cmds.push(format!(
                "networksetup -setsocksfirewallproxystate {q} off || FAIL=1"
            ));
            admin_cmds.push(format!(
                "(networksetup -setsocksfirewallproxystate {q} off && OK=1) || true"
            ));
        }
    }
    direct_cmds.push("exit $FAIL".to_string());
    admin_cmds.push("[ \"$OK\" -eq 1 ]".to_string());

    // Try direct first (succeeds without prompt if user has admin network privileges), else single macOS prompt
    let direct_script = direct_cmds.join("; ");
    let direct = Command::new("sh").args(["-c", &direct_script]).status();
    if matches!(direct, Ok(s) if s.success()) {
        return Ok(());
    }
    run_macos_admin_script(&admin_cmds.join("; "))
}

/// Splits a shell-style strategy string into discrete argv tokens, respecting double quotes
/// and removing outer argument quotes (e.g. `--payload="tls_client_hello"` -> `--payload=tls_client_hello`).
pub fn split_strategy_tokens(input: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut in_double = false;
    let mut has_token = false;

    for ch in input.chars() {
        match ch {
            '"' => {
                in_double = !in_double;
                has_token = true;
            }
            c if c.is_whitespace() && !in_double => {
                if has_token {
                    tokens.push(std::mem::take(&mut current));
                    has_token = false;
                }
            }
            c => {
                current.push(c);
                has_token = true;
            }
        }
    }

    if has_token {
        tokens.push(current);
    }
    tokens
}

/// Quotes an argv token safely for Cygwin (`cygwin1.dll`) command-line parsing.
pub fn format_cygwin_arg(tok: &str) -> String {
    let needs_quotes = tok.is_empty()
        || tok.chars().any(|c| {
            c.is_whitespace()
                || matches!(
                    c,
                    '\'' | '"' | '(' | ')' | ';' | '&' | '|' | '<' | '>' | '*' | '?' | '[' | ']' | '$' | '^'
                )
        });
    if !needs_quotes {
        return tok.to_string();
    }

    let mut out = String::with_capacity(tok.len() + 2);
    out.push('"');
    let mut backslashes = 0usize;
    for ch in tok.chars() {
        match ch {
            '\\' => backslashes += 1,
            '"' => {
                for _ in 0..(backslashes * 2 + 1) {
                    out.push('\\');
                }
                out.push('"');
                backslashes = 0;
            }
            c => {
                for _ in 0..backslashes {
                    out.push('\\');
                }
                backslashes = 0;
                out.push(c);
            }
        }
    }
    for _ in 0..(backslashes * 2) {
        out.push('\\');
    }
    out.push('"');
    out
}

pub fn format_cygwin_cmdline(args: &[String]) -> String {
    args.iter()
        .map(|a| format_cygwin_arg(a))
        .collect::<Vec<_>>()
        .join(" ")
}

/// Ensures `--lua-init=...` arguments containing single quotes (`'`) include whitespace
/// so `windows-service`'s Win32 `shell_escape` always wraps them in `"..."` for Cygwin.
pub fn ensure_cygwin_safe_for_scm(arg: &str) -> String {
    if arg.starts_with("--lua-init=")
        && !arg.starts_with("--lua-init=@")
        && arg.contains('\'')
        && !arg.chars().any(char::is_whitespace)
    {
        format!("{arg} ")
    } else {
        arg.to_string()
    }
}

#[derive(Clone)]
pub struct ZapretProcessManager {
    config: ConfigService,
    active: Arc<Mutex<Option<Child>>>,
    #[allow(dead_code)]
    manual_active: Arc<AtomicBool>,
    #[allow(dead_code)]
    watch_gen: Arc<AtomicU64>,
}

impl ZapretProcessManager {
    pub fn new(config: ConfigService) -> Self {
        Self {
            config,
            active: Arc::new(Mutex::new(None)),
            manual_active: Arc::new(AtomicBool::new(false)),
            watch_gen: Arc::new(AtomicU64::new(0)),
        }
    }

    pub fn clear_memory_handles(&self) {
        #[cfg(target_os = "linux")]
        {
            self.watch_gen.fetch_add(1, Ordering::SeqCst);
            self.manual_active.store(false, Ordering::SeqCst);
        }
        let mut guard = self.active.lock().unwrap();
        if let Some(mut child) = guard.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }

    pub fn is_running(&self) -> bool {
        #[cfg(target_os = "linux")]
        {
            if !self.manual_active.load(Ordering::SeqCst) {
                return false;
            }
            let alive = is_process_running_by_name("nfqws2");
            if !alive {
                self.manual_active.store(false, Ordering::SeqCst);
            }
            return alive;
        }
        #[cfg(not(target_os = "linux"))]
        {
            let mut guard = self.active.lock().unwrap();
            if let Some(child) = guard.as_mut() {
                match child.try_wait() {
                    Ok(None) => return true,
                    _ => {
                        *guard = None;
                        return false;
                    }
                }
            }
            false
        }
    }

    /// Detects both a tracked child handle and an orphan manual engine process.
    pub fn is_running_or_orphan(&self, is_service_running: bool) -> bool {
        #[cfg(target_os = "linux")]
        {
            !is_service_running && is_process_running_by_name("nfqws2")
        }
        #[cfg(target_os = "macos")]
        {
            if self.is_running() {
                return true;
            }
            !is_service_running && is_process_running_by_name("ciadpi")
        }
        #[cfg(target_os = "windows")]
        {
            if self.is_running() {
                return true;
            }
            !is_service_running && is_process_running_by_name("winws2")
        }
    }

    /// Builds platform-specific engine argv tokens (winws2 on Windows, nfqws2 on Linux, ciadpi on macOS).
    pub fn build_command_tokens(
        &self,
        strategy: &str,
        filter_mode: FilterMode,
    ) -> (PathBuf, Vec<String>) {
        #[cfg(target_os = "macos")]
        {
            return self.build_byedpi_tokens(strategy, filter_mode, MACOS_SOCKS_PORT);
        }

        #[cfg(not(target_os = "macos"))]
        {
            let exe_path = self.config.winws2_exe_path();
            let lua_dir = self.config.lua_dir();
            let exclude_path = self.config.path(ConfigFileKind::ExcludeList);

            let raw_tokens = split_strategy_tokens(strategy.trim());
            // Strip Windows-only `--wf-*` flags on Linux (`nfqws2` uses iptables NFQUEUE).
            #[cfg(target_os = "linux")]
            let all_tokens: Vec<String> = raw_tokens
                .into_iter()
                .filter(|t| !t.starts_with("--wf-"))
                .collect();
            #[cfg(target_os = "windows")]
            let all_tokens = raw_tokens;

            let mut args = Vec::with_capacity(all_tokens.len() + 14);

            #[cfg(target_os = "windows")]
            {
                let strategy_has_wf = all_tokens.iter().any(|t| t.starts_with("--wf-"));
                if !strategy_has_wf {
                    args.push("--wf-l3=ipv4".to_string());
                    args.push("--wf-tcp-out=0-65535".to_string());
                    args.push("--wf-udp-out=0-52,54-66,69-65535".to_string());
                }
            }

            #[cfg(target_os = "linux")]
            {
                args.push("--qnum=200".to_string());
                args.push("--fwmark=0x40000000".to_string());
                args.push("--uid=0:0".to_string());
            }

            for lua_file in ["zapret-lib.lua", "zapret-antidpi.lua", "zapret-auto.lua"] {
                let p = lua_dir.join(lua_file);
                args.push(format!("--lua-init=@{}", p.display()));
            }

            let mut profiles: Vec<Vec<String>> = Vec::new();
            let mut current: Vec<String> = Vec::new();
            let mut separators: Vec<String> = Vec::new();

            for tok in all_tokens {
                if tok == "--new" || tok.starts_with("--new=") {
                    profiles.push(std::mem::take(&mut current));
                    separators.push(tok);
                } else {
                    current.push(tok);
                }
            }
            profiles.push(current);

            let hostlist_arg = match filter_mode {
                FilterMode::Auto => Some(format!(
                    "--hostlist-auto={}",
                    self.config.path(ConfigFileKind::AutoHostlist).display()
                )),
                FilterMode::Manual => Some(format!(
                    "--hostlist={}",
                    self.config.path(ConfigFileKind::Hostlist).display()
                )),
                FilterMode::Disabled => None,
            };
            let exclude_arg = format!("--hostlist-exclude={}", exclude_path.display());

            let mut emitted = 0usize;
            for (idx, profile) in profiles.into_iter().enumerate() {
                if profile.is_empty() {
                    continue;
                }
                if emitted > 0 {
                    let sep = separators
                        .get(idx.saturating_sub(1))
                        .cloned()
                        .unwrap_or_else(|| "--new".to_string());
                    args.push(sep);
                }

                let has_exclude = profile
                    .iter()
                    .any(|t| t.starts_with("--hostlist-exclude="));
                let has_hostlist = profile
                    .iter()
                    .any(|t| t.starts_with("--hostlist=") || t.starts_with("--hostlist-auto="));

                if !has_exclude {
                    args.push(exclude_arg.clone());
                }
                if !has_hostlist {
                    if let Some(ref hl) = hostlist_arg {
                        args.push(hl.clone());
                    }
                }
                args.extend(profile);
                emitted += 1;
            }

            (exe_path, args)
        }
    }

    #[cfg(target_os = "macos")]
    pub fn build_byedpi_tokens(
        &self,
        strategy: &str,
        filter_mode: FilterMode,
        port: u16,
    ) -> (PathBuf, Vec<String>) {
        let exe_path = self.config.winws2_exe_path();
        let host_path = self.config.path(ConfigFileKind::Hostlist);
        let exclude_path = self.config.path(ConfigFileKind::ExcludeList);

        let effective = if strategy.contains("--lua-desync") || strategy.trim().is_empty() {
            crate::config::BYEDPI_GLOBAL_STRATEGY
        } else {
            strategy.trim()
        };
        let strat_tokens = split_strategy_tokens(effective);

        let mut args = vec![
            "-i".to_string(),
            "127.0.0.1".to_string(),
            "-p".to_string(),
            port.to_string(),
            "-c".to_string(),
            "512".to_string(),
        ];

        let uses_hosts = strat_tokens
            .iter()
            .any(|t| t == "-H" || t == "--hosts" || t.starts_with("--hosts="));

        if !uses_hosts {
            let host_non_empty = fs::read_to_string(&host_path)
                .map(|s| !s.trim().is_empty())
                .unwrap_or(false);
            let exclude_non_empty = fs::read_to_string(&exclude_path)
                .map(|s| !s.trim().is_empty())
                .unwrap_or(false);

            match filter_mode {
                FilterMode::Manual => {
                    if host_non_empty {
                        args.push("-H".to_string());
                        args.push(host_path.display().to_string());
                        args.extend(strat_tokens);
                        args.push("-A".to_string());
                        args.push("none".to_string());
                    } else {
                        args.extend(strat_tokens);
                    }
                }
                FilterMode::Disabled | FilterMode::Auto => {
                    if exclude_non_empty {
                        // Restrict exclude group to TCP TLS/HTTP (-K t,h) so UDP/QUIC/Discord desync (-a) runs in group 1
                        args.push("-K".to_string());
                        args.push("t,h".to_string());
                        args.push("-H".to_string());
                        args.push(exclude_path.display().to_string());
                        args.push("-A".to_string());
                        args.push("none".to_string());
                    }
                    args.extend(strat_tokens);
                }
            }
        } else {
            args.extend(strat_tokens);
        }

        (exe_path, args)
    }

    /// Runs preflight CLI validation without intercepting traffic.
    pub async fn validate_preflight(
        &self,
        strategy: &str,
        filter_mode: FilterMode,
    ) -> Result<(), String> {
        self.config.verify_winws_runtime()?;

        #[cfg(target_os = "macos")]
        {
            let _ = (strategy, filter_mode);
            return Ok(());
        }

        #[cfg(not(target_os = "macos"))]
        {
            let (exe_path, mut args) = self.build_command_tokens(strategy, filter_mode);
            args.insert(0, "--intercept=0".to_string());
            let work_dir = self.config.zapret_winws_dir();

            tokio::task::spawn_blocking(move || {
                let mut cmd = Command::new(&exe_path);
                #[cfg(windows)]
                cmd.raw_arg(format_cygwin_cmdline(&args))
                    .creation_flags(CREATE_NO_WINDOW);
                #[cfg(not(windows))]
                cmd.args(&args);
                cmd.current_dir(&work_dir)
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped());

                match cmd.output() {
                    Ok(out) => {
                        if out.status.success() {
                            Ok(())
                        } else {
                            let code = out.status.code().unwrap_or(-1);
                            let combined = format_output_tail(
                                &String::from_utf8_lossy(&out.stdout),
                                &String::from_utf8_lossy(&out.stderr),
                            );
                            Err(format!("START_FAILED:{code}|{combined}"))
                        }
                    }
                    Err(e) => Err(format_spawn_error(&e)),
                }
            })
            .await
            .map_err(|e| e.to_string())?
        }
    }

    /// Brief foreground launch probe used when service start fails (Windows).
    #[allow(dead_code)]
    pub async fn diagnose_launch_failure(
        &self,
        strategy: String,
        filter_mode: FilterMode,
    ) -> String {
        let (exe_path, args) = self.build_command_tokens(&strategy, filter_mode);
        let work_dir = self.config.zapret_winws_dir();

        tokio::task::spawn_blocking(move || {
            let mut cmd = Command::new(&exe_path);
            #[cfg(windows)]
            cmd.raw_arg(format_cygwin_cmdline(&args))
                .creation_flags(CREATE_NO_WINDOW);
            #[cfg(not(windows))]
            cmd.args(&args);
            cmd.current_dir(&work_dir)
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());

            let mut child = match cmd.spawn() {
                Ok(c) => c,
                Err(e) => return format_spawn_error(&e),
            };

            let cap = Arc::new(Mutex::new(String::new()));
            let h1 = child.stdout.take().map(|r| spawn_capture_pipe(r, None, cap.clone()));
            let h2 = child.stderr.take().map(|r| spawn_capture_pipe(r, None, cap.clone()));

            let mut exited_code = None;
            for _ in 0..10 {
                std::thread::sleep(Duration::from_millis(150));
                if let Ok(Some(st)) = child.try_wait() {
                    exited_code = st.code();
                    break;
                }
            }
            if exited_code.is_none() {
                let _ = child.kill();
                let _ = child.wait();
            }
            if let Some(h) = h1 {
                let _ = h.join();
            }
            if let Some(h) = h2 {
                let _ = h.join();
            }
            let captured = cap.lock().unwrap().clone();
            if let Some(code) = exited_code {
                format!("exit={code} {}", summarize_lines(&captured))
            } else {
                summarize_lines(&captured)
            }
        })
        .await
        .unwrap_or_default()
    }

    pub async fn start<F>(
        &self,
        strategy: String,
        filter_mode: FilterMode,
        on_crash: F,
    ) -> Result<bool, String>
    where
        F: Fn() + Send + Sync + 'static,
    {
        self.config.verify_winws_runtime()?;

        #[cfg(target_os = "linux")]
        {
            return self.start_linux(strategy, filter_mode, on_crash).await;
        }

        #[cfg(target_os = "macos")]
        {
            return self.start_macos(strategy, filter_mode, on_crash).await;
        }

        #[cfg(target_os = "windows")]
        {
            let was_running = self.is_running() || is_process_running_by_name("winws2");
            if was_running {
                self.stop().await;
                tokio::time::sleep(Duration::from_millis(900)).await;
            }

            if is_process_running_by_name("winws2") {
                return Err("CONFLICT_WINWS2".to_string());
            }

            tokio::task::spawn_blocking(cleanup_stale_windivert_drivers)
                .await
                .ok();

            let (exe_path, args) = self.build_command_tokens(&strategy, filter_mode);
            let work_dir = exe_path
                .parent()
                .map(PathBuf::from)
                .unwrap_or_else(|| self.config.zapret_winws_dir());
            let log_path = self.config.crash_log_path();
            if let Some(parent) = log_path.parent() {
                let _ = fs::create_dir_all(parent);
            }

            let on_crash = Arc::new(on_crash);
            let mut last_failure = String::new();

            for attempt in 0..3 {
                let _ = fs::write(&log_path, "");

                let mut cmd = Command::new(&exe_path);
                cmd.raw_arg(format_cygwin_cmdline(&args))
                    .creation_flags(CREATE_NO_WINDOW)
                    .current_dir(&work_dir)
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped());

                match cmd.spawn() {
                    Ok(mut child) => {
                        let log_lock = Arc::new(Mutex::new(()));
                        let captured = Arc::new(Mutex::new(String::new()));
                        let out_h = child.stdout.take().map(|stdout| {
                            spawn_capture_pipe(
                                stdout,
                                Some((log_path.clone(), log_lock.clone())),
                                captured.clone(),
                            )
                        });
                        let err_h = child.stderr.take().map(|stderr| {
                            spawn_capture_pipe(
                                stderr,
                                Some((log_path.clone(), log_lock)),
                                captured.clone(),
                            )
                        });

                        let pid = child.id();
                        {
                            let mut guard = self.active.lock().unwrap();
                            *guard = Some(child);
                        }

                        tokio::time::sleep(Duration::from_millis(1000)).await;

                        let exit_status = {
                            let mut guard = self.active.lock().unwrap();
                            if let Some(ch) = guard.as_mut() {
                                match ch.try_wait() {
                                    Ok(None) => None,
                                    Ok(Some(st)) => {
                                        *guard = None;
                                        Some(st.code().unwrap_or(-1))
                                    }
                                    Err(_) => {
                                        *guard = None;
                                        Some(-1)
                                    }
                                }
                            } else {
                                Some(-1)
                            }
                        };

                        if let Some(code) = exit_status {
                            let _ = tokio::task::spawn_blocking(move || {
                                if let Some(h) = out_h {
                                    let _ = h.join();
                                }
                                if let Some(h) = err_h {
                                    let _ = h.join();
                                }
                            })
                            .await;

                            let detail = summarize_lines(&captured.lock().unwrap());
                            warn!(
                                "winws2 exited prematurely (attempt {}, code={}): {}",
                                attempt + 1,
                                code,
                                detail
                            );
                            last_failure = format!("START_FAILED:{code}|{detail}");

                            if attempt < 2 {
                                tokio::task::spawn_blocking(cleanup_stale_windivert_drivers)
                                    .await
                                    .ok();
                                tokio::time::sleep(Duration::from_millis(1000)).await;
                                continue;
                            }
                            return Err(last_failure);
                        }

                        info!("winws2 v1.0.9 started successfully (PID={})", pid);
                        self.spawn_crash_watcher(pid, on_crash.clone());
                        return Ok(true);
                    }
                    Err(e) => {
                        error!("Failed to spawn winws2 (attempt {}): {}", attempt + 1, e);
                        last_failure = format_spawn_error(&e);
                        if attempt < 2 {
                            tokio::time::sleep(Duration::from_millis(1000)).await;
                            continue;
                        }
                        return Err(last_failure);
                    }
                }
            }

            if last_failure.is_empty() {
                Ok(false)
            } else {
                Err(last_failure)
            }
        }
    }

    #[cfg(target_os = "linux")]
    async fn start_linux<F>(
        &self,
        strategy: String,
        filter_mode: FilterMode,
        on_crash: F,
    ) -> Result<bool, String>
    where
        F: Fn() + Send + Sync + 'static,
    {
        if is_process_running_by_name("nfqws2") {
            self.stop().await;
            tokio::time::sleep(Duration::from_millis(400)).await;
        }

        let (exe_path, mut args) = self.build_command_tokens(&strategy, filter_mode);
        let pid_path = PathBuf::from(LINUX_ROOT_PID_PATH);
        let log_path = PathBuf::from(LINUX_ROOT_LOG_PATH);

        args.insert(0, format!("--debug=@{}", log_path.display()));
        args.insert(0, format!("--pidfile={}", pid_path.display()));
        args.insert(0, "--daemon".to_string());

        let cmdline = std::iter::once(shell_quote_posix(&exe_path.display().to_string()))
            .chain(args.iter().map(|a| shell_quote_posix(a)))
            .collect::<Vec<_>>()
            .join(" ");

        let log_q = shell_quote_posix(LINUX_ROOT_LOG_PATH);
        let pid_q = shell_quote_posix(LINUX_ROOT_PID_PATH);
        let cleanup = linux_iptables_cleanup_snippet();
        let setup = linux_iptables_setup_snippet();

        // Atomic start in root-owned /run and /var/log (0644 readable by UI, no chmod 666 in $HOME).
        let script = format!(
            "set -e; install -d -m 0755 /run/zapretdpi-tr /var/log/zapretdpi-tr; {cleanup} rm -f {pid_q}; : > {log_q}; chmod 644 {log_q} 2>/dev/null || true; \
             if ! ({cmdline}); then chmod 644 {log_q} 2>/dev/null || true; exit 1; fi; \
             chmod 644 {log_q} 2>/dev/null || true; \
             if ! ({setup}); then \
               {cleanup} \
               if [ -f {pid_q} ]; then kill -TERM $(cat {pid_q}) 2>/dev/null || true; rm -f {pid_q}; fi; \
               exit 1; \
             fi"
        );

        let log_clone = log_path.clone();
        tokio::task::spawn_blocking(move || run_linux_privileged(&script))
            .await
            .map_err(|e| e.to_string())?
            .map_err(|err| {
                let tail = fs::read_to_string(&log_clone)
                    .map(|s| summarize_lines(&s))
                    .unwrap_or_default();
                format!("START_FAILED:-1|{err}\n{tail}")
            })?;

        tokio::time::sleep(Duration::from_millis(600)).await;
        if !is_process_running_by_name("nfqws2") {
            let tail = fs::read_to_string(&log_path)
                .map(|s| summarize_lines(&s))
                .unwrap_or_default();
            return Err(format!("START_FAILED:-1|{tail}"));
        }

        let watch_id = self.watch_gen.fetch_add(1, Ordering::SeqCst) + 1;
        self.manual_active.store(true, Ordering::SeqCst);
        info!("Linux nfqws2 v1.0.9 + NFQUEUE active (gen={}).", watch_id);

        let on_crash = Arc::new(on_crash);
        let watch_gen = self.watch_gen.clone();
        let manual_active = self.manual_active.clone();
        std::thread::spawn(move || loop {
            std::thread::sleep(Duration::from_secs(2));
            if watch_gen.load(Ordering::SeqCst) != watch_id {
                return;
            }
            if !is_process_running_by_name("nfqws2") {
                if watch_gen.load(Ordering::SeqCst) == watch_id {
                    manual_active.store(false, Ordering::SeqCst);
                    on_crash();
                }
                return;
            }
        });
        Ok(true)
    }

    #[cfg(target_os = "macos")]
    async fn start_macos<F>(
        &self,
        strategy: String,
        filter_mode: FilterMode,
        on_crash: F,
    ) -> Result<bool, String>
    where
        F: Fn() + Send + Sync + 'static,
    {
        if self.is_running() || is_process_running_by_name("ciadpi") {
            self.stop().await;
            tokio::time::sleep(Duration::from_millis(350)).await;
        }

        let (exe_path, args) = self.build_byedpi_tokens(&strategy, filter_mode, MACOS_SOCKS_PORT);
        let work_dir = self.config.zapret_winws_dir();
        let log_path = self.config.crash_log_path();
        if let Some(parent) = log_path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let _ = fs::write(&log_path, "");

        let mut cmd = Command::new(&exe_path);
        cmd.args(&args)
            .current_dir(&work_dir)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let mut child = cmd.spawn().map_err(|e| format_spawn_error(&e))?;
        let log_lock = Arc::new(Mutex::new(()));
        let captured = Arc::new(Mutex::new(String::new()));
        let _out_h = child.stdout.take().map(|stdout| {
            spawn_capture_pipe(
                stdout,
                Some((log_path.clone(), log_lock.clone())),
                captured.clone(),
            )
        });
        let _err_h = child.stderr.take().map(|stderr| {
            spawn_capture_pipe(
                stderr,
                Some((log_path.clone(), log_lock)),
                captured.clone(),
            )
        });

        let pid = child.id();
        {
            let mut guard = self.active.lock().unwrap();
            *guard = Some(child);
        }

        // Verify ciadpi is alive AND listening on 127.0.0.1:MACOS_SOCKS_PORT before enabling system proxy.
        let mut ready = false;
        for _ in 0..10 {
            tokio::time::sleep(Duration::from_millis(120)).await;
            if !self.is_running() {
                break;
            }
            if std::net::TcpStream::connect_timeout(
                &std::net::SocketAddr::from(([127, 0, 0, 1], MACOS_SOCKS_PORT)),
                Duration::from_millis(150),
            )
            .is_ok()
            {
                ready = true;
                break;
            }
        }
        if !ready || !self.is_running() {
            self.kill_local_child_only();
            let detail = summarize_lines(&captured.lock().unwrap());
            return Err(format!("START_FAILED:-1|{detail}"));
        }

        let proxy_res = tokio::task::spawn_blocking(|| set_macos_socks_proxy(true, MACOS_SOCKS_PORT))
            .await
            .map_err(|e| e.to_string())?;
        if let Err(err) = proxy_res {
            // Proxy was NOT enabled — kill ciadpi directly without prompting a second admin dialog.
            self.kill_local_child_only();
            return Err(format!("START_FAILED:-1|macOS SOCKS5 proxy error: {err}"));
        }

        info!(
            "macOS ByeDPI (ciadpi) active on 127.0.0.1:{} (PID={})",
            MACOS_SOCKS_PORT, pid
        );

        let on_crash = Arc::new(on_crash);
        let active = self.active.clone();
        std::thread::spawn(move || loop {
            std::thread::sleep(Duration::from_secs(1));
            let crashed = {
                let mut guard = active.lock().unwrap();
                match guard.as_mut() {
                    Some(ch) if ch.id() == pid => match ch.try_wait() {
                        Ok(Some(_)) | Err(_) => {
                            *guard = None;
                            true
                        }
                        Ok(None) => false,
                    },
                    _ => return,
                }
            };
            if crashed {
                let _ = set_macos_socks_proxy(false, MACOS_SOCKS_PORT);
                on_crash();
                return;
            }
        });

        Ok(true)
    }

    #[cfg(target_os = "macos")]
    fn kill_local_child_only(&self) {
        let mut guard = self.active.lock().unwrap();
        if let Some(mut child) = guard.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }

    pub async fn stop(&self) {
        #[cfg(target_os = "linux")]
        {
            self.watch_gen.fetch_add(1, Ordering::SeqCst);
            self.manual_active.store(false, Ordering::SeqCst);
            let legacy_pid = self.config.pid_file_path();
            let script = format!(
                "{cleanup} for PF in {root_pid} {legacy_pid}; do if [ -f \"$PF\" ]; then kill -TERM $(cat \"$PF\") 2>/dev/null || true; sleep 0.2; kill -9 $(cat \"$PF\") 2>/dev/null || true; rm -f \"$PF\"; fi; done; pkill -x nfqws2 2>/dev/null || true",
                cleanup = linux_iptables_cleanup_snippet(),
                root_pid = shell_quote_posix(LINUX_ROOT_PID_PATH),
                legacy_pid = shell_quote_posix(&legacy_pid.display().to_string())
            );
            tokio::task::spawn_blocking(move || {
                let _ = run_linux_privileged(&script);
            })
            .await
            .ok();
            tokio::time::sleep(Duration::from_millis(300)).await;
            return;
        }

        #[cfg(target_os = "macos")]
        {
            let child_opt = {
                let mut guard = self.active.lock().unwrap();
                guard.take()
            };
            tokio::task::spawn_blocking(move || {
                let _ = set_macos_socks_proxy(false, MACOS_SOCKS_PORT);
                if let Some(mut child) = child_opt {
                    let _ = child.kill();
                    let _ = child.wait();
                }
                if is_process_running_by_name("ciadpi") {
                    kill_process_tree_by_name("ciadpi");
                }
            })
            .await
            .ok();
            tokio::time::sleep(Duration::from_millis(250)).await;
            return;
        }

        #[cfg(target_os = "windows")]
        {
            let child_opt = {
                let mut guard = self.active.lock().unwrap();
                guard.take()
            };

            tokio::task::spawn_blocking(move || {
                if let Some(mut child) = child_opt {
                    let pid = child.id();
                    let _ = child.kill();
                    let _ = child.wait();
                    kill_process_tree_by_pid(pid);
                }
                if is_process_running_by_name("winws2") {
                    kill_process_tree_by_name("winws2.exe");
                }
            })
            .await
            .ok();

            tokio::time::sleep(Duration::from_millis(350)).await;
        }
    }

    #[cfg(target_os = "windows")]
    fn spawn_crash_watcher<F>(&self, expected_pid: u32, on_crash: Arc<F>)
    where
        F: Fn() + Send + Sync + 'static,
    {
        let active = self.active.clone();
        std::thread::spawn(move || loop {
            std::thread::sleep(Duration::from_secs(1));
            let crashed = {
                let mut guard = active.lock().unwrap();
                match guard.as_mut() {
                    Some(child) if child.id() == expected_pid => match child.try_wait() {
                        Ok(Some(_)) | Err(_) => {
                            *guard = None;
                            true
                        }
                        Ok(None) => false,
                    },
                    _ => return,
                }
            };
            if crashed {
                warn!("winws2 process (PID={}) exited unexpectedly.", expected_pid);
                on_crash();
                return;
            }
        });
    }
}

fn spawn_capture_pipe<R: std::io::Read + Send + 'static>(
    reader: R,
    log_target: Option<(PathBuf, Arc<Mutex<()>>)>,
    capture: Arc<Mutex<String>>,
) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        let buf = BufReader::new(reader);
        for line in buf.lines().map_while(Result::ok) {
            {
                let mut cap = capture.lock().unwrap();
                if cap.len() < 4096 {
                    cap.push_str(&line);
                    cap.push('\n');
                }
            }
            if let Some((ref log_path, ref lock)) = log_target {
                let _guard = lock.lock().unwrap();
                if let Ok(mut file) = OpenOptions::new().create(true).append(true).open(log_path) {
                    let _ = writeln!(file, "{line}");
                }
            }
        }
    })
}

fn format_spawn_error(err: &std::io::Error) -> String {
    let raw = err.raw_os_error().unwrap_or(-1);
    format!("SPAWN_ERROR:{raw}|{err}")
}

#[allow(dead_code)]
fn format_output_tail(stdout: &str, stderr: &str) -> String {
    let mut combined = String::new();
    if !stderr.trim().is_empty() {
        combined.push_str(stderr.trim());
    }
    if !stdout.trim().is_empty() {
        if !combined.is_empty() {
            combined.push('\n');
        }
        combined.push_str(stdout.trim());
    }
    summarize_lines(&combined)
}

fn summarize_lines(text: &str) -> String {
    let lines: Vec<&str> = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    let start = lines.len().saturating_sub(6);
    lines[start..].join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{DEFAULT_DUAL_STRATEGY, DEFAULT_GLOBAL_STRATEGY, PRESET_TURK_TELEKOM};

    #[test]
    fn splits_quoted_lua_init_and_desync_tokens() {
        let toks = split_strategy_tokens(DEFAULT_DUAL_STRATEGY);
        assert_eq!(toks[0], "--filter-tcp=443");
        assert_eq!(toks[1], "--filter-l7=tls");
        assert!(toks.contains(&"--new".to_string()));
        assert!(toks.contains(&"--lua-init=fake_default_tls = tls_mod(fake_default_tls,'rnd')".to_string()));
        let quoted =
            format_cygwin_arg("--lua-init=fake_default_tls=tls_mod(fake_default_tls,'rnd')");
        assert_eq!(
            quoted,
            r#""--lua-init=fake_default_tls=tls_mod(fake_default_tls,'rnd')""#
        );
        let scm_safe = ensure_cygwin_safe_for_scm(
            "--lua-init=fake_default_tls=tls_mod(fake_default_tls,'rnd')",
        );
        assert!(scm_safe.contains(' '));
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn builds_global_wf_and_lua_init_once_before_profiles() {
        let svc = ConfigService::new(None);
        let mgr = ZapretProcessManager::new(svc);
        let (_exe, args) = mgr.build_command_tokens(DEFAULT_GLOBAL_STRATEGY, FilterMode::Manual);

        assert_eq!(args.iter().filter(|a| a.starts_with("--wf-l3=")).count(), 1);
        assert_eq!(
            args.iter()
                .filter(|a| a.contains("zapret-lib.lua"))
                .count(),
            1
        );
        assert_eq!(args.iter().filter(|a| *a == "--new").count(), 2);
        assert_eq!(
            args.iter()
                .filter(|a| a.starts_with("--hostlist-exclude="))
                .count(),
            3
        );
        assert_eq!(
            args.iter()
                .filter(|a| a.starts_with("--hostlist="))
                .count(),
            3
        );

        let lib_pos = args
            .iter()
            .position(|a| a.contains("zapret-lib.lua"))
            .unwrap();
        let inline_pos = args
            .iter()
            .position(|a| a.contains("tls_mod(fake_default_tls"))
            .unwrap();
        assert!(lib_pos < inline_pos, "zapret-lib.lua must load before tls_mod");
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn builds_single_profile_cleanly() {
        let svc = ConfigService::new(None);
        let mgr = ZapretProcessManager::new(svc);
        let (_exe, args) = mgr.build_command_tokens(PRESET_TURK_TELEKOM, FilterMode::Disabled);
        assert!(!args.iter().any(|a| *a == "--new"));
        assert!(!args.iter().any(|a| a.starts_with("--hostlist=")));
        assert_eq!(
            args.iter()
                .filter(|a| a.starts_with("--hostlist-exclude="))
                .count(),
            1
        );
    }
}
