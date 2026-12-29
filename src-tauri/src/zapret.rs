use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use sysinfo::System;
use tracing::info;
#[cfg(any(windows, target_os = "macos"))]
use tracing::warn;
#[cfg(windows)]
use tracing::error;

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
    sys.refresh_processes_specifics(
        sysinfo::ProcessesToUpdate::All,
        true,
        sysinfo::ProcessRefreshKind::nothing(),
    );
    is_process_running_in_system(&sys, stem)
}

pub fn is_process_running_in_system(sys: &System, stem: &str) -> bool {
    let target = stem.to_ascii_lowercase();
    let target_exe = format!("{target}.exe");
    sys.processes().values().any(|p| {
        let name = p.name().to_string_lossy().to_ascii_lowercase();
        name == target || name == target_exe
    })
}

pub fn capture_process_snapshot() -> Option<System> {
    let mut sys = System::new().ok()?;
    sys.refresh_processes_specifics(
        sysinfo::ProcessesToUpdate::All,
        true,
        sysinfo::ProcessRefreshKind::nothing(),
    );
    Some(sys)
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
pub const LINUX_STAGED_BIN: &str = "/opt/zapretdpi-tr/nfqws2";
#[cfg(target_os = "linux")]
pub const LINUX_STAGED_LUA_DIR: &str = "/opt/zapretdpi-tr/lua";
#[cfg(target_os = "linux")]
pub const LINUX_STAGED_CONFIG_DIR: &str = "/opt/zapretdpi-tr/config";
#[cfg(target_os = "linux")]
pub const LINUX_STAGED_AUTOHOSTLIST: &str = "/var/lib/zapretdpi-tr/autohostlist.txt";

/// Stages nfqws2, Lua scripts, and hostlist/excludelist into root-owned /opt/zapretdpi-tr
/// and /var/lib/zapretdpi-tr (protects against noexec /home, encrypted $HOME, and SELinux 203/EXEC).
#[cfg(target_os = "linux")]
pub fn linux_stage_runtime_snippet(config: &ConfigService) -> String {
    let bin_q = shell_quote_posix(&config.winws2_exe_path().display().to_string());
    let lua_q = shell_quote_posix(&config.lua_dir().display().to_string());
    let host_q = shell_quote_posix(&config.path(ConfigFileKind::Hostlist).display().to_string());
    let excl_q = shell_quote_posix(&config.path(ConfigFileKind::ExcludeList).display().to_string());
    format!(
        "install -d -m 0755 -o root -g root /opt/zapretdpi-tr /opt/zapretdpi-tr/lua /opt/zapretdpi-tr/config /var/lib/zapretdpi-tr /var/log/zapretdpi-tr; \
         install -d -m 0755 -o 65534 -g 65534 /run/zapretdpi-tr; \
         chown 65534:65534 /run/zapretdpi-tr 2>/dev/null || true; \
         if [ ! -f {bin_q} ] || [ -L {bin_q} ]; then echo 'Refusing missing or symlinked nfqws2 binary' >&2; exit 1; fi; \
         install -m 0755 -o root -g root {bin_q} {LINUX_STAGED_BIN}; \
         rm -f {LINUX_STAGED_LUA_DIR}/*.lua; \
         for f in {lua_q}/*.lua; do [ -f \"$f\" ] && [ ! -L \"$f\" ] && install -m 0644 -o root -g root \"$f\" {LINUX_STAGED_LUA_DIR}/; done; \
         if [ -f {host_q} ] && [ ! -L {host_q} ]; then install -m 0644 -o root -g root {host_q} {LINUX_STAGED_CONFIG_DIR}/hostlist.txt; else : > {LINUX_STAGED_CONFIG_DIR}/hostlist.txt && chmod 0644 {LINUX_STAGED_CONFIG_DIR}/hostlist.txt; fi; \
         if [ -f {excl_q} ] && [ ! -L {excl_q} ]; then install -m 0644 -o root -g root {excl_q} {LINUX_STAGED_CONFIG_DIR}/excludelist.txt; else : > {LINUX_STAGED_CONFIG_DIR}/excludelist.txt && chmod 0644 {LINUX_STAGED_CONFIG_DIR}/excludelist.txt; fi; \
         if [ ! -f {LINUX_STAGED_AUTOHOSTLIST} ]; then : > {LINUX_STAGED_AUTOHOSTLIST}; fi; \
         chown 65534:65534 {LINUX_STAGED_AUTOHOSTLIST} 2>/dev/null || true; \
         chmod 0644 {LINUX_STAGED_AUTOHOSTLIST}; \
         command -v restorecon >/dev/null 2>&1 && restorecon -RF /opt/zapretdpi-tr /var/lib/zapretdpi-tr /var/log/zapretdpi-tr 2>/dev/null || true; "
    )
}

/// Rewrites user-directory Lua/hostlist paths in nfqws2 argv tokens to root-owned staged paths.
#[cfg(target_os = "linux")]
pub fn rewrite_linux_staged_args(config: &ConfigService, raw_args: Vec<String>) -> Vec<String> {
    let user_lua_prefix = format!("--lua-init=@{}/", config.lua_dir().display());
    let user_host = format!("--hostlist={}", config.path(ConfigFileKind::Hostlist).display());
    let user_excl = format!(
        "--hostlist-exclude={}",
        config.path(ConfigFileKind::ExcludeList).display()
    );
    let user_auto = format!(
        "--hostlist-auto={}",
        config.path(ConfigFileKind::AutoHostlist).display()
    );

    raw_args
        .into_iter()
        .map(|a| {
            if let Some(fname) = a.strip_prefix(&user_lua_prefix) {
                format!("--lua-init=@{LINUX_STAGED_LUA_DIR}/{fname}")
            } else if a == user_host {
                format!("--hostlist={LINUX_STAGED_CONFIG_DIR}/hostlist.txt")
            } else if a == user_excl {
                format!("--hostlist-exclude={LINUX_STAGED_CONFIG_DIR}/excludelist.txt")
            } else if a == user_auto {
                format!("--hostlist-auto={LINUX_STAGED_AUTOHOSTLIST}")
            } else {
                a
            }
        })
        .collect()
}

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
fn is_macos_socks_proxy_matching(services: &[String], enabled: bool, port: u16) -> bool {
    let want_enabled = if enabled { "Enabled: Yes" } else { "Enabled: No" };
    let want_port = format!("Port: {port}");
    for svc in services {
        let Ok(out) = Command::new("networksetup")
            .args(["-getsocksfirewallproxy", svc])
            .output()
        else {
            return false;
        };
        if !out.status.success() {
            return false;
        }
        let txt = String::from_utf8_lossy(&out.stdout);
        if !txt.lines().any(|l| l.trim() == want_enabled) {
            return false;
        }
        if enabled {
            if !txt.lines().any(|l| l.trim() == "Server: 127.0.0.1")
                || !txt.lines().any(|l| l.trim() == want_port)
            {
                return false;
            }
        }
    }
    true
}

#[cfg(target_os = "macos")]
pub fn has_any_macos_socks_proxy_enabled(port: u16) -> bool {
    let services = list_macos_network_services();
    let want_port = format!("Port: {port}");
    for svc in &services {
        let Ok(out) = Command::new("networksetup")
            .args(["-getsocksfirewallproxy", svc])
            .output()
        else {
            continue;
        };
        if !out.status.success() {
            continue;
        }
        let txt = String::from_utf8_lossy(&out.stdout);
        if txt.lines().any(|l| l.trim() == "Enabled: Yes")
            && txt.lines().any(|l| l.trim() == "Server: 127.0.0.1")
            && txt.lines().any(|l| l.trim() == want_port)
        {
            return true;
        }
    }
    false
}

#[cfg(target_os = "macos")]
pub fn set_macos_socks_proxy(enabled: bool, port: u16) -> Result<(), String> {
    let services = list_macos_network_services();
    if services.is_empty() {
        return Ok(());
    }
    if is_macos_socks_proxy_matching(&services, enabled, port) {
        return Ok(());
    }
    let mut direct_cmds = vec!["FAIL=0".to_string()];
    let mut rollback_cmds = Vec::new();
    let mut admin_cmds = vec!["OK=0".to_string()];
    for svc in &services {
        let q = format!("'{}'", svc.replace('\'', "'\\''"));
        if enabled {
            direct_cmds.push(format!(
                "(networksetup -setsocksfirewallproxy {q} 127.0.0.1 {port} && networksetup -setsocksfirewallproxystate {q} on) || FAIL=1"
            ));
            rollback_cmds.push(format!(
                "networksetup -setsocksfirewallproxystate {q} off 2>/dev/null || true"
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
    let admin_res = run_macos_admin_script(&admin_cmds.join("; "));
    if admin_res.is_err() && enabled && !rollback_cmds.is_empty() {
        // Roll back any interface that direct_cmds partially enabled before admin authorization was cancelled.
        let _ = Command::new("sh")
            .args(["-c", &rollback_cmds.join("; ")])
            .status();
    }
    admin_res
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

/// Ensures inline Lua arguments (`--lua-init=...`, `-lua-init=...`, and `luaexec:...code=...`)
/// containing single quotes (`'`) include whitespace so `windows-service`'s Win32 `shell_escape`
/// always wraps them in `"..."` and Cygwin's `build_argv()` does not strip the single quotes.
pub fn ensure_cygwin_safe_for_scm(arg: &str) -> String {
    if !arg.contains('\'') || arg.chars().any(char::is_whitespace) {
        return arg.to_string();
    }
    if (arg.starts_with("--lua-init=") && !arg.starts_with("--lua-init=@"))
        || (arg.starts_with("-lua-init=") && !arg.starts_with("-lua-init=@"))
    {
        return format!("{arg} ");
    }
    if (arg.starts_with("--lua-desync=luaexec:")
        || arg.starts_with("-lua-desync=luaexec:")
        || arg.starts_with("luaexec:"))
        && arg.contains("code=")
    {
        return arg.replacen("code=", "code= ", 1);
    }
    arg.to_string()
}

#[derive(Clone)]
pub struct ZapretProcessManager {
    config: ConfigService,
    active: Arc<Mutex<Option<Child>>>,
    #[allow(dead_code)]
    manual_active: Arc<AtomicBool>,
    #[allow(dead_code)]
    stopping: Arc<AtomicBool>,
    #[allow(dead_code)]
    watch_gen: Arc<AtomicU64>,
}

impl ZapretProcessManager {
    pub fn new(config: ConfigService) -> Self {
        Self {
            config,
            active: Arc::new(Mutex::new(None)),
            manual_active: Arc::new(AtomicBool::new(false)),
            stopping: Arc::new(AtomicBool::new(false)),
            watch_gen: Arc::new(AtomicU64::new(0)),
        }
    }

    pub fn set_suppress_crash_alerts(&self, suppress: bool) {
        self.stopping.store(suppress, Ordering::SeqCst);
    }

    pub fn clear_memory_handles(&self) {
        self.watch_gen.fetch_add(1, Ordering::SeqCst);
        #[cfg(target_os = "linux")]
        {
            self.manual_active.store(false, Ordering::SeqCst);
        }
        let mut guard = self.active.lock().unwrap();
        if let Some(mut child) = guard.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        drop(guard);
        self.stopping.store(false, Ordering::SeqCst);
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

    /// Detects both a tracked child handle and an orphan manual engine process, optionally reusing a single `System` snapshot.
    pub fn is_running_or_orphan_with_sys(
        &self,
        is_service_running: bool,
        sys: Option<&System>,
    ) -> bool {
        let check_name = |stem: &str| match sys {
            Some(s) => is_process_running_in_system(s, stem),
            None => is_process_running_by_name(stem),
        };
        #[cfg(target_os = "linux")]
        {
            !is_service_running && check_name("nfqws2")
        }
        #[cfg(target_os = "macos")]
        {
            if self.is_running() {
                return true;
            }
            !is_service_running && check_name("ciadpi")
        }
        #[cfg(target_os = "windows")]
        {
            if self.is_running() {
                return true;
            }
            !is_service_running && check_name("winws2")
        }
    }

    pub fn is_running_or_orphan(&self, is_service_running: bool) -> bool {
        self.is_running_or_orphan_with_sys(is_service_running, None)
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
            let all_tokens = sanitize_zapret2_user_tokens(raw_tokens);

            let mut args = Vec::with_capacity(all_tokens.len() + 14);

            #[cfg(target_os = "windows")]
            {
                let strategy_has_wf = all_tokens
                    .iter()
                    .any(|t| t.starts_with("--wf-") || t.starts_with("-wf-"));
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
                // Drop to unprivileged nobody:nogroup (65534:65534) while preserving CAP_NET_ADMIN|CAP_NET_RAW
                // via PR_SET_KEEPCAPS, so Lua's hardened io.open/os.remove cannot modify root-owned files.
                args.push("--uid=65534:65534".to_string());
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

                let has_opt = |names: &[&str]| {
                    profile.iter().any(|t| {
                        t.strip_prefix("--")
                            .or_else(|| t.strip_prefix('-'))
                            .map(|s| {
                                let k = s.split_once('=').map(|(k, _)| k).unwrap_or(s);
                                names.iter().any(|n| k.eq_ignore_ascii_case(n))
                            })
                            .unwrap_or(false)
                    })
                };
                let has_exclude = has_opt(&["hostlist-exclude"]);
                let has_hostlist = has_opt(&["hostlist", "hostlist-auto"]);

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
        let raw_tokens = split_strategy_tokens(effective);
        // Strip service-managed bind/daemon/exit flags (including combined short clusters like -ND)
        // so pasted CLI snippets cannot override port or daemonize orphan children.
        let mut strat_tokens = Vec::with_capacity(raw_tokens.len());
        let mut idx = 0;
        while idx < raw_tokens.len() {
            let t = &raw_tokens[idx];
            if t == "--" {
                idx += 1;
            } else if t.starts_with("--") {
                let base = t.split('=').next().unwrap_or(t);
                let is_forb_noarg = base.len() >= 3
                    && ["--daemon", "--help", "--version", "--transparent"]
                        .iter()
                        .any(|f| f.starts_with(base));
                let is_forb_val = base.len() >= 3
                    && ["--ip", "--port", "--pidfile", "--protect-path", "--cache-dump"]
                        .iter()
                        .any(|f| f.starts_with(base));
                if is_forb_noarg {
                    idx += 1;
                } else if is_forb_val {
                    idx += if t.contains('=') { 1 } else { 2 };
                } else {
                    strat_tokens.push(t.clone());
                    idx += 1;
                }
            } else if t.starts_with('-') && t.len() >= 2 {
                let bytes = t.as_bytes();
                let mut kept = String::from("-");
                let mut consume_next = false;
                let mut pass_next = false;
                let mut i = 1;
                while i < bytes.len() {
                    let ch = bytes[i] as char;
                    if matches!(ch, 'D' | 'h' | 'v' | 'E') {
                        i += 1;
                    } else if matches!(ch, 'i' | 'p' | 'w' | 'P' | 'y') {
                        if i == bytes.len() - 1 {
                            consume_next = true;
                        }
                        break;
                    } else {
                        kept.push(ch);
                        if matches!(
                            ch,
                            'I' | 'b' | 'c' | 'x' | 'A' | 'L' | 'u' | 'T' | 'B' | 'K' | 'H' | 'V'
                                | 'R' | 's' | 'd' | 'o' | 'q' | 'f' | 'n' | 't' | 'l' | 'O' | 'Q'
                                | 'e' | 'M' | 'r' | 'm' | 'a' | 'g' | 'W' | 'j' | 'C'
                        ) {
                            if i < bytes.len() - 1 {
                                kept.push_str(&t[i + 1..]);
                            } else {
                                pass_next = true;
                            }
                            break;
                        }
                        i += 1;
                    }
                }
                if kept.len() > 1 {
                    strat_tokens.push(kept);
                }
                if pass_next && idx + 1 < raw_tokens.len() {
                    strat_tokens.push(raw_tokens[idx + 1].clone());
                    idx += 2;
                } else {
                    idx += if consume_next { 2 } else { 1 };
                }
            } else {
                strat_tokens.push(t.clone());
                idx += 1;
            }
        }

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
            // Spawn ciadpi briefly on an ephemeral unused loopback port to validate CLI flags before
            // tearing down a working session or LaunchAgent.
            let probe_port = std::net::TcpListener::bind("127.0.0.1:0")
                .map_err(|e| format!("Preflight port bind failed: {e}"))?
                .local_addr()
                .map_err(|e| e.to_string())?
                .port();
            let (exe_path, args) = self.build_byedpi_tokens(strategy, filter_mode, probe_port);
            let work_dir = self.config.zapret_winws_dir();

            return tokio::task::spawn_blocking(move || {
                let mut child = Command::new(&exe_path)
                    .args(&args)
                    .current_dir(&work_dir)
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped())
                    .spawn()
                    .map_err(|e| format_spawn_error(&e))?;

                let mut bound_ok = false;
                for _ in 0..8 {
                    std::thread::sleep(Duration::from_millis(100));
                    match child.try_wait() {
                        Ok(Some(st)) => {
                            let out = child.wait_with_output().ok();
                            let combined = out
                                .map(|o| {
                                    format!(
                                        "{}\n{}",
                                        String::from_utf8_lossy(&o.stdout),
                                        String::from_utf8_lossy(&o.stderr)
                                    )
                                })
                                .unwrap_or_default();
                            let detail = summarize_lines(&combined);
                            return Err(format!(
                                "START_FAILED:{}|{detail}",
                                st.code().unwrap_or(-1)
                            ));
                        }
                        Ok(None) => {
                            if let Ok(mut stream) = std::net::TcpStream::connect_timeout(
                                &std::net::SocketAddr::from(([127, 0, 0, 1], probe_port)),
                                Duration::from_millis(100),
                            ) {
                                use std::io::{Read, Write};
                                let _ = stream.set_read_timeout(Some(Duration::from_millis(150)));
                                let _ = stream.set_write_timeout(Some(Duration::from_millis(150)));
                                let mut reply = [0u8; 2];
                                if stream.write_all(&[0x05, 0x01, 0x00]).is_ok()
                                    && stream.read_exact(&mut reply).is_ok()
                                    && reply == [0x05, 0x00]
                                {
                                    bound_ok = true;
                                    break;
                                }
                            }
                        }
                        Err(_) => break,
                    }
                }
                let _ = child.kill();
                let _ = child.wait();
                if bound_ok {
                    Ok(())
                } else {
                    Err("START_FAILED:-1|ByeDPI (ciadpi) failed preflight validation.".to_string())
                }
            })
            .await
            .map_err(|e| e.to_string())?;
        }

        #[cfg(target_os = "windows")]
        {
            let (exe_path, mut args) = self.build_command_tokens(strategy, filter_mode);
            args.insert(0, "--intercept=0".to_string());
            let work_dir = self.config.zapret_winws_dir();

            tokio::task::spawn_blocking(move || {
                let mut cmd = Command::new(&exe_path);
                cmd.raw_arg(format_cygwin_cmdline(&args))
                    .creation_flags(CREATE_NO_WINDOW)
                    .current_dir(&work_dir)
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

        #[cfg(target_os = "linux")]
        {
            // Unprivileged fast CLI/profile/hostlist check via --dry-run (without --uid, because
            // nfqws2 --intercept=0 runs droproot/dropcaps/rawsend_preinit before checking intercept=0
            // and fails with EPERM for non-root users). Full sandboxed Lua validation (--intercept=0
            // with lua_sec_harden() active) runs as root inside the staged pkexec script BEFORE
            // touching any running nfqws2, iptables rules, or systemd unit.
            let (exe_path, raw_args) = self.build_command_tokens(strategy, filter_mode);
            let mut args: Vec<String> = raw_args
                .into_iter()
                .filter(|a| !a.starts_with("--uid=") && !a.starts_with("--user="))
                .collect();
            args.insert(0, "--dry-run".to_string());
            let work_dir = self.config.zapret_winws_dir();

            tokio::task::spawn_blocking(move || {
                let mut cmd = Command::new(&exe_path);
                cmd.args(&args)
                    .current_dir(&work_dir)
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
                    // On `noexec /home` mounts, defer validation to the staged `/opt/zapretdpi-tr/nfqws2`
                    // root preflight inside start_linux / install_and_start_linux.
                    Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => Ok(()),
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
        self.validate_preflight(&strategy, filter_mode).await?;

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
                let _ = self.stop().await;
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
    pub fn build_linux_staged_preflight_cmd(
        &self,
        strategy: &str,
        filter_mode: FilterMode,
    ) -> String {
        let (_user_exe, raw_args) = self.build_command_tokens(strategy, filter_mode);
        let mut args = rewrite_linux_staged_args(&self.config, raw_args);
        args.insert(0, "--intercept=0".to_string());
        std::iter::once(shell_quote_posix(LINUX_STAGED_BIN))
            .chain(args.iter().map(|a| shell_quote_posix(a)))
            .collect::<Vec<_>>()
            .join(" ")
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
        // Stage nfqws2, Lua scripts, and hostlists into root-owned /opt/zapretdpi-tr and /var/lib/zapretdpi-tr,
        // run sandboxed Lua preflight (--intercept=0) BEFORE stopping any existing nfqws2, and replace it
        // atomically inside ONE single pkexec invocation (zero double prompts).
        let (_user_exe, raw_args) = self.build_command_tokens(&strategy, filter_mode);
        let mut args = rewrite_linux_staged_args(&self.config, raw_args);
        let pid_path = PathBuf::from(LINUX_ROOT_PID_PATH);
        let log_path = PathBuf::from(LINUX_ROOT_LOG_PATH);

        let preflight_cmd = self.build_linux_staged_preflight_cmd(&strategy, filter_mode);

        // Do NOT pass --debug=@... (grows unbounded per packet); redirect startup stdout/stderr into nfqws2.log instead.
        args.insert(0, format!("--pidfile={}", pid_path.display()));
        args.insert(0, "--daemon".to_string());

        let cmdline = std::iter::once(shell_quote_posix(LINUX_STAGED_BIN))
            .chain(args.iter().map(|a| shell_quote_posix(a)))
            .collect::<Vec<_>>()
            .join(" ");

        let stage_snippet = linux_stage_runtime_snippet(&self.config);
        let log_q = shell_quote_posix(LINUX_ROOT_LOG_PATH);
        let pid_q = shell_quote_posix(LINUX_ROOT_PID_PATH);
        let legacy_pid_q = shell_quote_posix(&self.config.pid_file_path().display().to_string());
        let cleanup = linux_iptables_cleanup_snippet();
        let setup = linux_iptables_setup_snippet();

        let script = format!(
            "set -e; {stage_snippet} \
             if ! ({preflight_cmd} > {log_q} 2>&1); then chmod 644 {log_q} 2>/dev/null || true; exit 1; fi; \
             {cleanup} \
             rm -f {legacy_pid_q} 2>/dev/null || true; \
             if [ -f {pid_q} ] && [ ! -L {pid_q} ]; then \
               P=$(head -n 1 {pid_q} 2>/dev/null | tr -cd '0-9'); \
               if [ -n \"$P\" ] && [ \"$(cat /proc/$P/comm 2>/dev/null)\" = 'nfqws2' ]; then \
                 kill -TERM \"$P\" 2>/dev/null || true; sleep 0.2; kill -9 \"$P\" 2>/dev/null || true; \
               fi; \
               rm -f {pid_q}; \
             fi; \
             pkill -x nfqws2 2>/dev/null || true; \
             : > {log_q}; chmod 644 {log_q} 2>/dev/null || true; \
             if ! ({cmdline} >> {log_q} 2>&1); then chmod 644 {log_q} 2>/dev/null || true; exit 1; fi; \
             chmod 644 {log_q} 2>/dev/null || true; \
             if ! ({setup}); then \
               {cleanup} \
               if [ -f {pid_q} ] && [ ! -L {pid_q} ]; then \
                 P=$(head -n 1 {pid_q} 2>/dev/null | tr -cd '0-9'); \
                 if [ -n \"$P\" ] && [ \"$(cat /proc/$P/comm 2>/dev/null)\" = 'nfqws2' ]; then \
                   kill -TERM \"$P\" 2>/dev/null || true; sleep 0.2; kill -9 \"$P\" 2>/dev/null || true; \
                 fi; \
                 rm -f {pid_q}; \
               fi; \
               pkill -x nfqws2 2>/dev/null || true; \
               exit 1; \
             fi; \
             sleep 0.3; \
             if ! pgrep -x nfqws2 >/dev/null 2>&1; then \
               {cleanup} \
               rm -f {pid_q}; \
               exit 1; \
             fi"
        );

        self.stopping.store(true, Ordering::SeqCst);
        let log_clone = log_path.clone();
        let res = tokio::task::spawn_blocking(move || run_linux_privileged(&script))
            .await
            .map_err(|e| e.to_string())?;

        if let Err(err) = res {
            // If old nfqws2 was killed before the new launch failed, invalidate the old watcher
            // before clearing `stopping` so no spurious zapret-crashed dialog fires 2s later.
            // If pkexec was cancelled and old nfqws2 survived, preserve the live watcher intact.
            if !is_process_running_by_name("nfqws2") {
                self.watch_gen.fetch_add(1, Ordering::SeqCst);
                self.manual_active.store(false, Ordering::SeqCst);
            }
            self.stopping.store(false, Ordering::SeqCst);
            let tail = fs::read_to_string(&log_clone)
                .map(|s| summarize_lines(&s))
                .unwrap_or_default();
            return Err(format!("START_FAILED:-1|{err}\n{tail}"));
        }

        tokio::time::sleep(Duration::from_millis(600)).await;
        if !is_process_running_by_name("nfqws2") {
            self.watch_gen.fetch_add(1, Ordering::SeqCst);
            self.manual_active.store(false, Ordering::SeqCst);
            self.stopping.store(false, Ordering::SeqCst);
            let tail = fs::read_to_string(&log_path)
                .map(|s| summarize_lines(&s))
                .unwrap_or_default();
            return Err(format!("START_FAILED:-1|{tail}"));
        }
        let watch_id = self.watch_gen.fetch_add(1, Ordering::SeqCst) + 1;
        self.manual_active.store(true, Ordering::SeqCst);
        self.stopping.store(false, Ordering::SeqCst);
        info!("Linux nfqws2 v1.0.9 + NFQUEUE active (gen={}).", watch_id);

        let on_crash = Arc::new(on_crash);
        let watch_gen = self.watch_gen.clone();
        let manual_active = self.manual_active.clone();
        let stopping = self.stopping.clone();
        std::thread::spawn(move || loop {
            std::thread::sleep(Duration::from_secs(2));
            if watch_gen.load(Ordering::SeqCst) != watch_id {
                return;
            }
            if stopping.load(Ordering::SeqCst) {
                continue;
            }
            if !is_process_running_by_name("nfqws2") {
                if watch_gen.load(Ordering::SeqCst) == watch_id && !stopping.load(Ordering::SeqCst) {
                    manual_active.store(false, Ordering::SeqCst);
                    on_crash();
                    return;
                }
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
        // Replace any already-running ciadpi cleanly in-place without bouncing the system SOCKS5 proxy
        // (avoids unnecessary macOS admin prompts when switching strategy live).
        let proxy_was_active =
            tokio::task::spawn_blocking(|| has_any_macos_socks_proxy_enabled(MACOS_SOCKS_PORT))
                .await
                .unwrap_or(false);
        let was_running = self.is_running() || is_process_running_by_name("ciadpi");
        if was_running {
            self.kill_local_child_only();
            tokio::task::spawn_blocking(|| {
                if is_process_running_by_name("ciadpi") {
                    kill_process_tree_by_name("ciadpi");
                }
            })
            .await
            .ok();
            tokio::time::sleep(Duration::from_millis(250)).await;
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

        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(e) => {
                if proxy_was_active {
                    let _ = tokio::task::spawn_blocking(|| set_macos_socks_proxy(false, MACOS_SOCKS_PORT)).await;
                }
                return Err(format_spawn_error(&e));
            }
        };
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
            if proxy_was_active {
                // Replacement ciadpi failed while SOCKS5 proxy was still ON from prior session; disable it so internet never blackholes!
                let _ = tokio::task::spawn_blocking(|| set_macos_socks_proxy(false, MACOS_SOCKS_PORT)).await;
            }
            let detail = summarize_lines(&captured.lock().unwrap());
            return Err(format!("START_FAILED:-1|{detail}"));
        }

        let proxy_res = tokio::task::spawn_blocking(|| set_macos_socks_proxy(true, MACOS_SOCKS_PORT))
            .await
            .map_err(|e| e.to_string())?;
        if let Err(err) = proxy_res {
            if proxy_was_active {
                // Existing interface(s) already have SOCKS5 enabled from the prior session; keep the healthy
                // replacement ciadpi alive so cancelling a prompt for a newly attached adapter never blackholes internet.
                warn!(
                    "macOS SOCKS5 proxy update skipped/failed during live switch ({}); keeping replacement ciadpi active on 127.0.0.1:{}.",
                    err, MACOS_SOCKS_PORT
                );
            } else {
                // Proxy was NOT enabled — kill ciadpi directly without prompting a second admin dialog.
                self.kill_local_child_only();
                return Err(format!("START_FAILED:-1|macOS SOCKS5 proxy error: {err}"));
            }
        }

        info!(
            "macOS ByeDPI (ciadpi) active on 127.0.0.1:{} (PID={})",
            MACOS_SOCKS_PORT, pid
        );

        let watch_id = self.watch_gen.fetch_add(1, Ordering::SeqCst) + 1;
        let on_crash = Arc::new(on_crash);
        let active = self.active.clone();
        let stopping = self.stopping.clone();
        let watch_gen = self.watch_gen.clone();
        std::thread::spawn(move || loop {
            std::thread::sleep(Duration::from_secs(1));
            if watch_gen.load(Ordering::SeqCst) != watch_id {
                return;
            }
            if stopping.load(Ordering::SeqCst) {
                continue;
            }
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
            if crashed && watch_gen.load(Ordering::SeqCst) == watch_id && !stopping.load(Ordering::SeqCst) {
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

    pub async fn stop(&self) -> Result<(), String> {
        #[cfg(target_os = "linux")]
        {
            let legacy_pid = self.config.pid_file_path();
            let script = format!(
                "{cleanup} rm -f {legacy_pid} 2>/dev/null || true; \
                 if [ -f {root_pid} ] && [ ! -L {root_pid} ]; then \
                   P=$(head -n 1 {root_pid} 2>/dev/null | tr -cd '0-9'); \
                   if [ -n \"$P\" ] && [ \"$(cat /proc/$P/comm 2>/dev/null)\" = 'nfqws2' ]; then \
                     kill -TERM \"$P\" 2>/dev/null || true; sleep 0.2; kill -9 \"$P\" 2>/dev/null || true; \
                   fi; \
                   rm -f {root_pid}; \
                 fi; \
                 pkill -x nfqws2 2>/dev/null || true",
                cleanup = linux_iptables_cleanup_snippet(),
                root_pid = shell_quote_posix(LINUX_ROOT_PID_PATH),
                legacy_pid = shell_quote_posix(&legacy_pid.display().to_string())
            );
            self.stopping.store(true, Ordering::SeqCst);
            let res = tokio::task::spawn_blocking(move || run_linux_privileged(&script))
                .await
                .map_err(|e| e.to_string())?;
            if let Err(err) = res {
                // Keep manual_active & crash watcher intact if user cancelled pkexec!
                self.stopping.store(false, Ordering::SeqCst);
                return Err(err);
            }
            self.watch_gen.fetch_add(1, Ordering::SeqCst);
            self.manual_active.store(false, Ordering::SeqCst);
            self.stopping.store(false, Ordering::SeqCst);
            tokio::time::sleep(Duration::from_millis(300)).await;
            return Ok(());
        }

        #[cfg(target_os = "macos")]
        {
            // Disable system SOCKS5 proxy FIRST; if admin auth fails/is cancelled, keep ciadpi alive
            // so the user's internet is never left broken pointing at a dead 127.0.0.1:1080 proxy!
            tokio::task::spawn_blocking(|| set_macos_socks_proxy(false, MACOS_SOCKS_PORT))
                .await
                .map_err(|e| e.to_string())??;

            let child_opt = {
                let mut guard = self.active.lock().unwrap();
                guard.take()
            };
            tokio::task::spawn_blocking(move || {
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
            return Ok(());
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
            Ok(())
        }
    }

    #[cfg(target_os = "windows")]
    fn spawn_crash_watcher<F>(&self, expected_pid: u32, on_crash: Arc<F>)
    where
        F: Fn() + Send + Sync + 'static,
    {
        let watch_id = self.watch_gen.fetch_add(1, Ordering::SeqCst) + 1;
        let active = self.active.clone();
        let stopping = self.stopping.clone();
        let watch_gen = self.watch_gen.clone();
        std::thread::spawn(move || loop {
            std::thread::sleep(Duration::from_secs(1));
            if watch_gen.load(Ordering::SeqCst) != watch_id {
                return;
            }
            if stopping.load(Ordering::SeqCst) {
                continue;
            }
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
            if crashed && watch_gen.load(Ordering::SeqCst) == watch_id && !stopping.load(Ordering::SeqCst) {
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
        let mut buf = BufReader::new(reader);
        let mut raw = Vec::new();
        while matches!(buf.read_until(b'\n', &mut raw), Ok(n) if n > 0) {
            let line = String::from_utf8_lossy(&raw)
                .trim_end_matches(['\r', '\n'])
                .to_string();
            raw.clear();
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

/// Strips flags managed by ZapretDPI-TR or unsafe for privileged/preflight execution from user strategies.
///
/// `winws2` and `nfqws2` use `getopt_long_only`, which accepts single-dash long options (`-intercept=1`,
/// `-interp`) AND unambiguous prefix abbreviations (`--interc=1`, `--interp`, `--da`). Therefore we strip
/// leading `--` or `-` and match any non-empty prefix of every forbidden option:
/// - Both Windows & Linux (no/optional arg): `--dry-run`, `--interpreter` (disables Lua sandbox!),
///   `--daemon`, `--version`, `--help`, `--chdir`, `--writable`/`--writeable`, `--nlm-list`, `--debug`.
/// - Both Windows & Linux (required arg): `--intercept` (prevents preflight deadlock), `--pidfile`,
///   `--wf-save`.
/// - Linux only (required arg): `--qnum`, `--fwmark`, `--uid`, `--user`, and Windows-only `--wf*`.
/// - Drops standalone `--` terminators and normalizes `-new`/`-new=...` to `--new`/`--new=...`.
#[cfg(not(target_os = "macos"))]
fn sanitize_zapret2_user_tokens(raw_tokens: Vec<String>) -> Vec<String> {
    const FORBIDDEN_NO_ARG: &[&str] = &[
        "dry-run",
        "interpreter",
        "daemon",
        "version",
        "help",
        "chdir",
        "writable",
        "writeable",
        "nlm-list",
    ];
    const FORBIDDEN_REQ_ARG: &[&str] = &["intercept", "pidfile", "wf-save"];
    #[cfg(target_os = "linux")]
    const LINUX_REQ_ARG: &[&str] = &["qnum", "fwmark", "uid", "user"];

    let mut out = Vec::with_capacity(raw_tokens.len());
    let mut i = 0usize;
    while i < raw_tokens.len() {
        let tok = &raw_tokens[i];
        if tok == "--" {
            i += 1;
            continue;
        }
        if let Some(after_dash) = tok.strip_prefix("--").or_else(|| tok.strip_prefix('-')) {
            let (raw_name, opt_val) = match after_dash.split_once('=') {
                Some((k, v)) => (k, Some(v)),
                None => (after_dash, None),
            };
            let opt_name = raw_name.to_ascii_lowercase();
            let has_eq = opt_val.is_some();

            if !opt_name.is_empty() {
                // Normalize both single-dash (`-new`, `-ne`) and double-dash abbreviation (`--ne`) so
                // build_command_tokens always sees profile boundaries and injects hostlist/exclude flags.
                if opt_name == "new" || opt_name == "ne" {
                    if let Some(v) = opt_val {
                        out.push(format!("--new={v}"));
                    } else {
                        out.push("--new".to_string());
                    }
                    i += 1;
                    continue;
                }

                // Strip `--debug` (prevents arbitrary `@file` writes and unbounded 24/7 log growth).
                if "debug".starts_with(&opt_name) {
                    i += 1;
                    if !has_eq && i < raw_tokens.len() {
                        let next_l = raw_tokens[i].to_ascii_lowercase();
                        if next_l.starts_with('@')
                            || matches!(next_l.as_str(), "0" | "1" | "syslog" | "android")
                        {
                            i += 1;
                        }
                    }
                    continue;
                }

                if FORBIDDEN_NO_ARG.iter().any(|f| f.starts_with(&opt_name)) {
                    i += 1;
                    continue;
                }

                // Strip user-supplied `--hostlist-auto`, `--hostlist-auto-debug`, and `--fuzz` using
                // exact/minimum unambiguous prefixes so legitimate `--hostlist` / `--hostlist-exclude`
                // and `--hostlist-auto-fail-threshold` tuning options are never stripped.
                let is_auto_or_fuzz_forbidden = opt_name == "hostlist-auto"
                    || (opt_name.starts_with("hostlist-auto-d")
                        && "hostlist-auto-debug".starts_with(&opt_name))
                    || (opt_name.starts_with("fu") && "fuzz".starts_with(&opt_name));

                #[cfg(target_os = "linux")]
                let is_req_forbidden = is_auto_or_fuzz_forbidden
                    || FORBIDDEN_REQ_ARG.iter().any(|f| f.starts_with(&opt_name))
                    || opt_name == "wf"
                    || opt_name.starts_with("wf-")
                    || LINUX_REQ_ARG.iter().any(|f| f.starts_with(&opt_name));
                #[cfg(not(target_os = "linux"))]
                let is_req_forbidden = is_auto_or_fuzz_forbidden
                    || FORBIDDEN_REQ_ARG.iter().any(|f| f.starts_with(&opt_name));
                if is_req_forbidden {
                    i += 1;
                    if !has_eq && i < raw_tokens.len() && !raw_tokens[i].starts_with('-') {
                        i += 1;
                    }
                    continue;
                }
            }
        }

        out.push(tok.clone());
        i += 1;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::DEFAULT_DUAL_STRATEGY;
    #[cfg(target_os = "windows")]
    use crate::config::{DEFAULT_GLOBAL_STRATEGY, PRESET_TURK_TELEKOM};

    #[cfg(not(target_os = "macos"))]
    #[test]
    fn strips_intercept_and_dry_run_flags_from_user_strategy() {
        let raw = split_strategy_tokens(
            "--intercept=1 -intercept=1 --interc=1 --intercept 1 --interpreter -interp --dry-run --dry --daemon --pidfile=/tmp/p --wf-save=/tmp/w --debug=@/tmp/d --version --chdir=/tmp --writable=/tmp --hostlist-auto=/tmp/a --hostlist-auto-debug=/tmp/ad --hostlist-auto-d /tmp/ad2 --fuzz=/tmp/f --fu /tmp/f2 -- --filter-tcp=443 -new --ne=udp --hostlist=custom.txt --hostlist-auto-fail-threshold=3 --payload=tls_client_hello --lua-desync=fake:blob=fake_default_tls --in-range=x1",
        );
        let clean = sanitize_zapret2_user_tokens(raw);
        assert_eq!(
            clean,
            vec![
                "--filter-tcp=443",
                "--new",
                "--new=udp",
                "--hostlist=custom.txt",
                "--hostlist-auto-fail-threshold=3",
                "--payload=tls_client_hello",
                "--lua-desync=fake:blob=fake_default_tls",
                "--in-range=x1",
            ]
        );
    }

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
        let luaexec_safe = ensure_cygwin_safe_for_scm(
            "--lua-desync=luaexec:code=desync.patmod=tls_mod(fake_default_tls,'rnd,dupsid,padencap',desync.reasm_data)",
        );
        assert!(luaexec_safe.contains("code= desync.patmod"));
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
