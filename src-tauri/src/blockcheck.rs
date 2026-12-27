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

        #[cfg(target_os = "macos")]
        {
            let res = self.run_macos_byedpi_scan(mode, target_domain, on_event).await;
            self.running.store(false, Ordering::SeqCst);
            return res;
        }

        #[cfg(not(target_os = "macos"))]
        {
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
                #[cfg(target_os = "linux")]
                let mut cmd = if crate::config::is_unix_root() {
                    let mut c = Command::new(&bash_path);
                    c.arg(&posix_script);
                    c
                } else {
                    let mut c = Command::new("pkexec");
                    c.arg(&bash_path).arg(&posix_script);
                    c
                };

                #[cfg(target_os = "windows")]
                let mut cmd = {
                    let mut c = Command::new(&bash_path);
                    c.arg(&posix_script).creation_flags(CREATE_NO_WINDOW);
                    c
                };

                cmd.current_dir(&blockcheck_dir)
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped());

                let mut child = match cmd.spawn() {
                    Ok(c) => c,
                    Err(e) => {
                        on_event(BlockcheckEvent {
                            kind: "error".to_string(),
                            line: Some(format!("[Hata] Blockcheck başlatılamadı: {e}")),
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

    #[cfg(target_os = "macos")]
    async fn run_macos_byedpi_scan<F>(
        &self,
        mode: ScanMode,
        target_domain: String,
        on_event: F,
    ) -> Result<Vec<String>, String>
    where
        F: Fn(BlockcheckEvent) + Send + Sync + 'static,
    {
        use std::io::Write;
        use std::net::{TcpStream, ToSocketAddrs};

        let exe_path = self.config.winws2_exe_path();
        if !exe_path.exists() {
            return Err(format!("MISSING_RUNTIME_FILES:{}", exe_path.display()));
        }

        let domain = sanitize_domain(&target_domain);
        let domain = if domain.is_empty() {
            "discord.com".to_string()
        } else {
            domain.split_whitespace().next().unwrap_or("discord.com").to_string()
        };

        let cancel_flag = self.cancel_flag.clone();
        let active_pid = self.active_pid.clone();

        tokio::task::spawn_blocking(move || {
            let candidates: &[(&str, &str)] = &[
                ("Türkiye Global", crate::config::BYEDPI_GLOBAL_STRATEGY),
                ("Türkiye Çift Profil", crate::config::BYEDPI_DUAL_STRATEGY),
                ("Türk Telekom", crate::config::BYEDPI_TURK_TELEKOM),
                ("Superonline", crate::config::BYEDPI_SUPERONLINE),
                ("Vodafone", crate::config::BYEDPI_VODAFONE),
                ("Telekom Mobil", crate::config::BYEDPI_TELEKOM_MOBIL),
            ];

            on_event(BlockcheckEvent {
                kind: "line".to_string(),
                line: Some(format!("[macOS ByeDPI] Hedef: {domain} — stratejiler taranıyor...")),
                strategies: Vec::new(),
            });

            let ip = match (domain.as_str(), 443).to_socket_addrs().ok().and_then(|mut it| {
                it.find(|a| a.is_ipv4()).map(|a| match a.ip() {
                    std::net::IpAddr::V4(v4) => v4.octets(),
                    _ => [0, 0, 0, 0],
                })
            }) {
                Some(octets) => octets,
                None => {
                    on_event(BlockcheckEvent {
                        kind: "error".to_string(),
                        line: Some(format!("[Hata] {domain} IP adresi çözümlenemedi.")),
                        strategies: Vec::new(),
                    });
                    return Ok(Vec::new());
                }
            };

            let mut found = Vec::new();
            const SCAN_PORT: u16 = 1089;

            for (label, strat) in candidates {
                if cancel_flag.load(Ordering::SeqCst) {
                    on_event(BlockcheckEvent {
                        kind: "cancelled".to_string(),
                        line: None,
                        strategies: Vec::new(),
                    });
                    return Ok(Vec::new());
                }

                let mut args = vec![
                    "-i".to_string(),
                    "127.0.0.1".to_string(),
                    "-p".to_string(),
                    SCAN_PORT.to_string(),
                ];
                args.extend(crate::zapret::split_strategy_tokens(strat));

                let mut child = match Command::new(&exe_path)
                    .args(&args)
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .spawn()
                {
                    Ok(c) => c,
                    Err(e) => {
                        on_event(BlockcheckEvent {
                            kind: "line".to_string(),
                            line: Some(format!("[{label}] başlatma hatası: {e}")),
                            strategies: Vec::new(),
                        });
                        continue;
                    }
                };

                *active_pid.lock().unwrap() = Some(child.id());
                std::thread::sleep(Duration::from_millis(250));

                let ok = (|| -> Option<bool> {
                    let mut stream = TcpStream::connect_timeout(
                        &std::net::SocketAddr::from(([127, 0, 0, 1], SCAN_PORT)),
                        Duration::from_secs(2),
                    )
                    .ok()?;
                    stream.set_read_timeout(Some(Duration::from_secs(3))).ok()?;
                    stream.write_all(&[0x05, 0x01, 0x00]).ok()?;
                    let mut gr = [0u8; 2];
                    std::io::Read::read_exact(&mut stream, &mut gr).ok()?;
                    if gr != [0x05, 0x00] {
                        return Some(false);
                    }
                    let req = [0x05, 0x01, 0x00, 0x01, ip[0], ip[1], ip[2], ip[3], 0x01, 0xBB];
                    stream.write_all(&req).ok()?;
                    let mut rep = [0u8; 10];
                    std::io::Read::read_exact(&mut stream, &mut rep).ok()?;
                    if rep[1] != 0x00 {
                        return Some(false);
                    }
                    // Minimal TLS 1.2 ClientHello with SNI
                    let sni = domain.as_bytes();
                    let sni_ext_len = 5 + sni.len();
                    let ext_total = 4 + sni_ext_len;
                    let mut body = Vec::new();
                    body.extend_from_slice(&[0x03, 0x03]);
                    body.extend_from_slice(&[0x42u8; 32]);
                    body.push(0);
                    body.extend_from_slice(&[0x00, 0x04, 0xC0, 0x2F, 0xC0, 0x2B, 0x01, 0x00]);
                    body.extend_from_slice(&(ext_total as u16).to_be_bytes());
                    body.extend_from_slice(&[0x00, 0x00]);
                    body.extend_from_slice(&(sni_ext_len as u16).to_be_bytes());
                    body.extend_from_slice(&((3 + sni.len()) as u16).to_be_bytes());
                    body.push(0x00);
                    body.extend_from_slice(&(sni.len() as u16).to_be_bytes());
                    body.extend_from_slice(sni);

                    let hs_len = body.len();
                    let rec_len = 4 + hs_len;
                    let mut pkt = Vec::with_capacity(5 + rec_len);
                    pkt.extend_from_slice(&[0x16, 0x03, 0x01]);
                    pkt.extend_from_slice(&(rec_len as u16).to_be_bytes());
                    pkt.push(0x01);
                    pkt.push(((hs_len >> 16) & 0xFF) as u8);
                    pkt.push(((hs_len >> 8) & 0xFF) as u8);
                    pkt.push((hs_len & 0xFF) as u8);
                    pkt.extend_from_slice(&body);
                    stream.write_all(&pkt).ok()?;

                    let mut hdr = [0u8; 5];
                    std::io::Read::read_exact(&mut stream, &mut hdr).ok()?;
                    Some(hdr[0] == 0x16)
                })()
                .unwrap_or(false);

                let _ = child.kill();
                let _ = child.wait();
                *active_pid.lock().unwrap() = None;

                if ok {
                    on_event(BlockcheckEvent {
                        kind: "line".to_string(),
                        line: Some(format!("[OK] {label}: {strat}")),
                        strategies: Vec::new(),
                    });
                    found.push((*strat).to_string());
                    if mode == ScanMode::Fast {
                        break;
                    }
                } else {
                    on_event(BlockcheckEvent {
                        kind: "line".to_string(),
                        line: Some(format!("[FAIL] {label}")),
                        strategies: Vec::new(),
                    });
                }
            }

            on_event(BlockcheckEvent {
                kind: "done".to_string(),
                line: None,
                strategies: found.clone(),
            });
            Ok(found)
        })
        .await
        .map_err(|e| e.to_string())?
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
    s.chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ' '))
        .collect::<String>()
        .trim()
        .to_string()
}

#[allow(dead_code)]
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
