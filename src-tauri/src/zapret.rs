use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use sysinfo::System;
use tracing::{error, info, warn};

use crate::config::{ConfigFileKind, ConfigService};
use crate::models::FilterMode;
use crate::service::{scm_delete_service, scm_stop_service};

#[cfg(windows)]
use std::os::windows::process::CommandExt;

#[cfg(windows)]
pub const CREATE_NO_WINDOW: u32 = 0x0800_0000;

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
    let mut cmd = Command::new("taskkill.exe");
    cmd.args(["/F", "/IM", exe_name, "/T"])
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    #[cfg(windows)]
    cmd.creation_flags(CREATE_NO_WINDOW);
    let _ = cmd.status();
}

pub fn kill_process_tree_by_pid(pid: u32) {
    let mut cmd = Command::new("taskkill.exe");
    cmd.args(["/F", "/T", "/PID", &pid.to_string()])
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    #[cfg(windows)]
    cmd.creation_flags(CREATE_NO_WINDOW);
    let _ = cmd.status();
}

/// Removes stale WinDivert driver registrations left behind by uninstalled/other DPI tools
/// (e.g. GoodbyeDPI, moved portable folders) when no winws2 instance is active.
pub fn cleanup_stale_windivert_drivers() {
    if is_process_running_by_name("winws2") {
        return;
    }
    for drv in ["WinDivert", "WinDivert14", "monkey"] {
        scm_stop_service(drv);
        scm_delete_service(drv);
    }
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
/// Unlike Win32 `CommandLineToArgvW`, Cygwin strips unquoted single quotes (`'...'`)
/// unless the argument is enclosed in double quotes (`"..."`).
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
}

impl ZapretProcessManager {
    pub fn new(config: ConfigService) -> Self {
        Self {
            config,
            active: Arc::new(Mutex::new(None)),
        }
    }

    pub fn is_running(&self) -> bool {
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

    /// Detects both a tracked child handle and an orphan manual `winws2.exe` process
    /// (e.g. if the user closed and reopened the GUI while manual mode stayed running).
    pub fn is_running_or_orphan(&self, is_service_running: bool) -> bool {
        if self.is_running() {
            return true;
        }
        !is_service_running && is_process_running_by_name("winws2")
    }

    /// Builds clean, duplicate-free `zapret2 v1.0.9` argv tokens:
    /// - Global WinDivert constructor options (`--wf-*`) ONCE at the front.
    /// - Global Lua stdlib init (`zapret-lib.lua`, `zapret-antidpi.lua`, `zapret-auto.lua`) ONCE at the front
    ///   BEFORE any strategy-level `--lua-init="..."` calls so `tls_mod` etc. are always loaded first.
    /// - Per-profile `--hostlist-exclude` and optional `--hostlist` / `--hostlist-auto` without duplicates.
    pub fn build_command_tokens(
        &self,
        strategy: &str,
        filter_mode: FilterMode,
    ) -> (PathBuf, Vec<String>) {
        let exe_path = self.config.winws2_exe_path();
        let lua_dir = self.config.lua_dir();
        let exclude_path = self.config.path(ConfigFileKind::ExcludeList);

        let all_tokens = split_strategy_tokens(strategy.trim());
        let strategy_has_wf = all_tokens.iter().any(|t| t.starts_with("--wf-"));

        let mut args = Vec::with_capacity(all_tokens.len() + 12);

        if !strategy_has_wf {
            args.push("--wf-l3=ipv4".to_string());
            args.push("--wf-tcp-out=0-65535".to_string());
            args.push("--wf-udp-out=0-52,54-66,69-65535".to_string());
        }

        // Load Lua libraries ONCE globally before any profile's inline --lua-init.
        for lua_file in ["zapret-lib.lua", "zapret-antidpi.lua", "zapret-auto.lua"] {
            let p = lua_dir.join(lua_file);
            args.push(format!("--lua-init=@{}", p.display()));
        }

        // Partition strategy tokens into profiles separated by `--new` (or `--new=...`).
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

    /// Runs `winws2.exe --intercept=0 ...` to validate CLI options and Lua scripts
    /// without opening WinDivert (catches syntax/Lua issues immediately).
    pub async fn validate_preflight(
        &self,
        strategy: &str,
        filter_mode: FilterMode,
    ) -> Result<(), String> {
        self.config.verify_winws_runtime()?;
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

    /// Brief foreground launch probe used only when Windows Service fails to start,
    /// so we can surface the exact WinDivert/winws2 stderr output to the user.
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

        let was_running = self.is_running() || is_process_running_by_name("winws2");
        if was_running {
            self.stop().await;
            tokio::time::sleep(Duration::from_millis(900)).await;
        }

        if is_process_running_by_name("winws2") {
            return Err("CONFLICT_WINWS2".to_string());
        }

        // Clear any stale WinDivert driver registration left by other tools or moved folders.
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
            // Reset crash log for a clean view of this launch attempt.
            let _ = fs::write(&log_path, "");

            let mut cmd = Command::new(&exe_path);
            #[cfg(windows)]
            cmd.raw_arg(format_cygwin_cmdline(&args))
                .creation_flags(CREATE_NO_WINDOW);
            #[cfg(not(windows))]
            cmd.args(&args);
            cmd.current_dir(&work_dir)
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
                        // Allow pipe threads to drain final stderr lines.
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

                        // On retry, also reset WinDivert driver in case of transient handle lock.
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

    pub async fn stop(&self) {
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
        // Cygwin quoting must wrap tokens with single quotes in double quotes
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
