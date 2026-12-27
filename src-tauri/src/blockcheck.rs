use std::fs;
use std::io::{BufRead, BufReader};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::config::ConfigService;
use crate::models::{BlockcheckEvent, ScanMode};
use crate::zapret::kill_process_tree_by_pid;

#[cfg(windows)]
use std::os::windows::process::CommandExt;
#[cfg(windows)]
use crate::zapret::CREATE_NO_WINDOW;

#[derive(Clone)]
pub struct BlockcheckRunner {
    config: ConfigService,
    cancel_flag: Arc<AtomicBool>,
    running: Arc<AtomicBool>,
    active_pid: Arc<Mutex<Option<u32>>>,
}

impl BlockcheckRunner {
    pub fn new(config: ConfigService) -> Self {
        Self {
            config,
            cancel_flag: Arc::new(AtomicBool::new(false)),
            running: Arc::new(AtomicBool::new(false)),
            active_pid: Arc::new(Mutex::new(None)),
        }
    }

    pub fn is_running(&self) -> bool {
        self.running.load(Ordering::SeqCst)
    }

    pub fn cancel(&self) {
        self.cancel_flag.store(true, Ordering::SeqCst);
        let pid_opt = { *self.active_pid.lock().unwrap() };
        if let Some(pid) = pid_opt {
            kill_process_tree_by_pid(pid);
        }
    }

    pub async fn run<F>(
        &self,
        mode: ScanMode,
        target_domain: String,
        on_event: F,
    ) -> Result<Vec<String>, String>
    where
        F: Fn(BlockcheckEvent) + Send + Sync + 'static,
    {
        if self.running.swap(true, Ordering::SeqCst) {
            return Err("Blockcheck is already running.".to_string());
        }
        self.cancel_flag.store(false, Ordering::SeqCst);

        let bash_path = self.config.cygwin_bash_path();
        if !bash_path.exists() {
            self.running.store(false, Ordering::SeqCst);
            return Err(format!("CYGWIN_MISSING:{}", bash_path.display()));
        }

        let blockcheck_dir = self.config.blockcheck_dir();
        let log_path = self.config.blockcheck2_log();
        let sh_script = blockcheck_dir.join("zapret2").join("blog.sh");

        if log_path.exists() {
            let _ = fs::remove_file(&log_path);
        }

        let sanitized_domain = sanitize_domain(&target_domain);
        if !sanitized_domain.is_empty() && sh_script.exists() {
            inject_target_domain_lf(&sh_script, &sanitized_domain)?;
        }

        let posix_script = sh_script.display().to_string().replace('\\', "/");
        let cancel_flag = self.cancel_flag.clone();
        let active_pid = self.active_pid.clone();
        let running = self.running.clone();
        let on_event = Arc::new(on_event);

        let result = tokio::task::spawn_blocking(move || {
            let mut cmd = Command::new(&bash_path);
            cmd.arg(&posix_script)
                .current_dir(&blockcheck_dir)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            #[cfg(windows)]
            cmd.creation_flags(CREATE_NO_WINDOW);

            let mut child = match cmd.spawn() {
                Ok(c) => c,
                Err(e) => {
                    on_event(BlockcheckEvent {
                        kind: "error".to_string(),
                        line: Some(format!("[Hata] Cygwin başlatılamadı: {e}")),
                        strategies: Vec::new(),
                    });
                    return Ok(Vec::new());
                }
            };

            let pid = child.id();
            {
                *active_pid.lock().unwrap() = Some(pid);
            }

            let output_buf = Arc::new(Mutex::new(String::new()));

            let stdout_handle = child.stdout.take().map(|stdout| {
                let buf = output_buf.clone();
                let cb = on_event.clone();
                std::thread::spawn(move || {
                    for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                        {
                            let mut s = buf.lock().unwrap();
                            s.push_str(&line);
                            s.push('\n');
                        }
                        cb(BlockcheckEvent {
                            kind: "line".to_string(),
                            line: Some(line),
                            strategies: Vec::new(),
                        });
                    }
                })
            });

            let stderr_handle = child.stderr.take().map(|stderr| {
                let buf = output_buf.clone();
                let cb = on_event.clone();
                std::thread::spawn(move || {
                    for line in BufReader::new(stderr).lines().map_while(Result::ok) {
                        {
                            let mut s = buf.lock().unwrap();
                            s.push_str(&line);
                            s.push('\n');
                        }
                        cb(BlockcheckEvent {
                            kind: "line".to_string(),
                            line: Some(line),
                            strategies: Vec::new(),
                        });
                    }
                })
            });

            let start = Instant::now();
            let timeout = Duration::from_secs(12 * 60);
            let mut found_strategies: Vec<String> = Vec::new();
            let mut cancelled = false;

            loop {
                if cancel_flag.load(Ordering::SeqCst) {
                    cancelled = true;
                    kill_process_tree_by_pid(pid);
                    break;
                }

                if matches!(child.try_wait(), Ok(Some(_)) | Err(_)) {
                    break;
                }

                if start.elapsed() >= timeout {
                    kill_process_tree_by_pid(pid);
                    break;
                }

                std::thread::sleep(Duration::from_millis(250));

                let snapshot = output_buf.lock().unwrap().clone();
                let filtered = snapshot.replace("iana.org", "IGNORE");
                found_strategies = extract_zapret2_strategies(&filtered);

                if mode == ScanMode::Fast && !found_strategies.is_empty() {
                    kill_process_tree_by_pid(pid);
                    break;
                }
                if mode == ScanMode::Smart && found_strategies.len() >= 10 {
                    kill_process_tree_by_pid(pid);
                    break;
                }
            }

            let _ = child.wait();
            if let Some(h) = stdout_handle {
                let _ = h.join();
            }
            if let Some(h) = stderr_handle {
                let _ = h.join();
            }

            {
                *active_pid.lock().unwrap() = None;
            }

            let final_output = output_buf.lock().unwrap().clone();
            let _ = fs::write(&log_path, &final_output);

            if cancelled {
                on_event(BlockcheckEvent {
                    kind: "cancelled".to_string(),
                    line: None,
                    strategies: Vec::new(),
                });
                return Ok(Vec::new());
            }

            let filtered = final_output.replace("iana.org", "IGNORE");
            for s in extract_zapret2_strategies(&filtered) {
                if !found_strategies.contains(&s) {
                    found_strategies.push(s);
                }
            }

            on_event(BlockcheckEvent {
                kind: "done".to_string(),
                line: None,
                strategies: found_strategies.clone(),
            });

            Ok(found_strategies)
        })
        .await
        .map_err(|e| e.to_string())?;

        running.store(false, Ordering::SeqCst);
        result
    }
}

pub fn sanitize_domain(raw: &str) -> String {
    let mut s = raw.trim().to_string();
    if let Some(stripped) = s.strip_prefix("https://") {
        s = stripped.to_string();
    } else if let Some(stripped) = s.strip_prefix("http://") {
        s = stripped.to_string();
    }
    if let Some((host, _)) = s.split_once('/') {
        s = host.to_string();
    }
    // Keep only safe hostname/space-separated domain characters (blocks shell injection).
    s.chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ' '))
        .collect::<String>()
        .trim()
        .to_string()
}

/// Strictly preserves Unix LF (`\n`) line endings required by Cygwin Bash!
fn inject_target_domain_lf(script_path: &std::path::Path, domain: &str) -> Result<(), String> {
    let raw = fs::read_to_string(script_path).map_err(|e| e.to_string())?;
    let normalized = raw.replace("\r\n", "\n").replace('\r', "\n");
    let mut replaced = false;
    let lines: Vec<String> = normalized
        .lines()
        .map(|line| {
            if !replaced && line.starts_with("export DOMAINS_DEFAULT=") {
                replaced = true;
                format!("export DOMAINS_DEFAULT=\"{domain}\"")
            } else {
                line.to_string()
            }
        })
        .collect();
    let final_text = lines.join("\n") + "\n";
    fs::write(script_path, final_text.as_bytes()).map_err(|e| e.to_string())
}

pub fn extract_zapret2_strategies(log_content: &str) -> Vec<String> {
    let mut strategies = Vec::new();
    let lines: Vec<&str> = log_content.lines().collect();
    for i in 0..lines.len() {
        if lines[i].to_ascii_lowercase().contains("iana.org") {
            continue;
        }
        if lines[i].contains("!!!!! AVAILABLE !!!!!") && i > 0 {
            let prev = lines[i - 1];
            let marker = "--wf-tcp-out=443";
            if let Some(pos) = prev.to_ascii_lowercase().find(marker) {
                let raw = prev[pos + marker.len()..].trim();
                if !raw.is_empty() {
                    let formatted = format_strategy_quotes(raw);
                    if !strategies.contains(&formatted) {
                        strategies.push(formatted);
                    }
                }
            }
        }
    }
    strategies
}

pub fn format_strategy_quotes(raw: &str) -> String {
    crate::zapret::split_strategy_tokens(raw)
        .into_iter()
        .map(|token| {
            if let Some(eq) = token.find('=') {
                if eq > 0 {
                    let key = &token[..=eq];
                    let val = token[eq + 1..].trim_matches('"');
                    return format!("{key}\"{val}\"");
                }
            }
            token
        })
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preserves_spaces_inside_quoted_lua_init() {
        let input = r#"--lua-init="fake_default_tls = tls_mod(fake_default_tls,'rnd')" --payload=tls_client_hello"#;
        let out = format_strategy_quotes(input);
        assert_eq!(
            out,
            r#"--lua-init="fake_default_tls = tls_mod(fake_default_tls,'rnd')" --payload="tls_client_hello""#
        );
    }
}
