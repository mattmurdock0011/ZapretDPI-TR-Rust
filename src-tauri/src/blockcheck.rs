use std::fs;
use std::io::{BufRead, BufReader};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::config::ConfigService;
use crate::models::{BlockcheckEvent, ScanMode};
#[cfg(not(target_os = "linux"))]
use crate::zapret::kill_process_tree_by_pid;

#[cfg(windows)]
use std::os::windows::process::CommandExt;
#[cfg(windows)]
use crate::zapret::CREATE_NO_WINDOW;

pub struct RunningGuard {
    running: Arc<AtomicBool>,
}

impl Drop for RunningGuard {
    fn drop(&mut self) {
        self.running.store(false, Ordering::SeqCst);
    }
}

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
        // On Linux, the blocking loop gracefully terminates root blockcheck2.sh via a single privileged stop
        // so its EXIT/TERM trap cleans up temporary iptables/nftables rules without double pkexec prompts.
        #[cfg(not(target_os = "linux"))]
        {
            let pid_opt = { *self.active_pid.lock().unwrap() };
            if let Some(pid) = pid_opt {
                kill_process_tree_by_pid(pid);
            }
        }
    }

    pub fn try_begin_run(&self) -> Result<RunningGuard, String> {
        if self.running.swap(true, Ordering::SeqCst) {
            return Err("ALREADY_RUNNING".to_string());
        }
        self.cancel_flag.store(false, Ordering::SeqCst);
        Ok(RunningGuard {
            running: self.running.clone(),
        })
    }

    pub async fn run_with_guard<F>(
        &self,
        _guard: RunningGuard,
        mode: ScanMode,
        target_domain: String,
        on_event: F,
    ) -> Result<Vec<String>, String>
    where
        F: Fn(BlockcheckEvent) + Send + Sync + 'static,
    {
        if self.cancel_flag.load(Ordering::SeqCst) {
            on_event(BlockcheckEvent {
                kind: "cancelled".to_string(),
                line: None,
                strategies: Vec::new(),
            });
            return Ok(Vec::new());
        }

        let cfg_sync = self.config.clone();
        tokio::task::spawn_blocking(move || {
            #[cfg(windows)]
            let req = cfg_sync.cygwin_bash_path();
            #[cfg(not(windows))]
            let req = cfg_sync.winws2_exe_path();
            cfg_sync.ensure_runtime_file_if_needed(&req);
        })
        .await
        .ok();

        if self.cancel_flag.load(Ordering::SeqCst) {
            on_event(BlockcheckEvent {
                kind: "cancelled".to_string(),
                line: None,
                strategies: Vec::new(),
            });
            return Ok(Vec::new());
        }

        #[cfg(target_os = "macos")]
        {
            return self.run_macos_byedpi_scan(mode, target_domain, on_event).await;
        }

        #[cfg(not(target_os = "macos"))]
        {
            let bash_path = self.config.cygwin_bash_path();
            if !bash_path.exists() {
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

            #[cfg(target_os = "windows")]
            let posix_script = sh_script.display().to_string().replace('\\', "/");
            let cancel_flag = self.cancel_flag.clone();
            let active_pid = self.active_pid.clone();
            let on_event = Arc::new(on_event);

            let result = tokio::task::spawn_blocking(move || {
                #[cfg(target_os = "linux")]
                let mut cmd = {
                    // Stage blockcheck into root-owned /opt/zapretdpi-tr/blockcheck so it executes even on `noexec /home`
                    // or enforcing SELinux hosts, and run inside ONE pkexec session.
                    // POSIX 2.9.3.1 redirects stdin of background (...) & jobs to /dev/null in non-interactive sh,
                    // so duplicate original stdin onto fd 3 (`exec 3<&0`) before spawning the EOF watcher.
                    let src_z2 = blockcheck_dir.join("zapret2");
                    let wrapper = format!(
                        "set -e; \
                         install -d -m 0755 -o root -g root /opt/zapretdpi-tr/blockcheck; \
                         rm -rf /opt/zapretdpi-tr/blockcheck/zapret2; \
                         cp -R {src_z2} /opt/zapretdpi-tr/blockcheck/zapret2; \
                         chown -R root:root /opt/zapretdpi-tr/blockcheck/zapret2; \
                         find /opt/zapretdpi-tr/blockcheck/zapret2 -type f -name '*.sh' -exec chmod 0755 {{}} +; \
                         chmod 0755 /opt/zapretdpi-tr/blockcheck/zapret2/nfq2/nfqws2 /opt/zapretdpi-tr/blockcheck/zapret2/mdig/mdig /opt/zapretdpi-tr/blockcheck/zapret2/ip2net/ip2net 2>/dev/null || true; \
                         command -v restorecon >/dev/null 2>&1 && restorecon -RF /opt/zapretdpi-tr/blockcheck 2>/dev/null || true; \
                         cd /opt/zapretdpi-tr/blockcheck; \
                         set +e; \
                         exec 3<&0; \
                         if command -v setsid >/dev/null 2>&1; then \
                           setsid {bash} /opt/zapretdpi-tr/blockcheck/zapret2/blog.sh </dev/null 3<&- & \
                         else \
                           {bash} /opt/zapretdpi-tr/blockcheck/zapret2/blog.sh </dev/null 3<&- & \
                         fi; \
                         BPID=$!; \
                         (cat <&3 >/dev/null 2>&1; kill -TERM -$BPID 2>/dev/null || true; pkill -TERM -P $BPID 2>/dev/null || true; kill -TERM $BPID 2>/dev/null || true; i=0; while [ $i -lt 30 ] && (kill -0 -$BPID 2>/dev/null || kill -0 $BPID 2>/dev/null); do sleep 0.1; i=$((i+1)); done; kill -KILL -$BPID 2>/dev/null || true; pkill -KILL -P $BPID 2>/dev/null || true; kill -KILL $BPID 2>/dev/null || true; pkill -x nfqws2 2>/dev/null || true) >/dev/null 2>&1 & WPID=$!; \
                         exec 3<&-; wait $BPID; RC=$?; kill -TERM $WPID 2>/dev/null || true; pkill -TERM -P $WPID 2>/dev/null || true; exit $RC",
                        src_z2 = crate::zapret::shell_quote_posix(&src_z2.display().to_string()),
                        bash = crate::zapret::shell_quote_posix(&bash_path.display().to_string()),
                    );
                    if crate::config::is_unix_root() {
                        let mut c = Command::new("sh");
                        c.args(["-c", &wrapper]);
                        c
                    } else {
                        let mut c = Command::new("pkexec");
                        c.args(["sh", "-c", &wrapper]);
                        c
                    }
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
                        let msg = format!("Blockcheck failed to start: {e}");
                        on_event(BlockcheckEvent {
                            kind: "error".to_string(),
                            line: Some(msg.clone()),
                            strategies: Vec::new(),
                        });
                        return Err(msg);
                    }
                };

                // Keep stdin open on Linux until we want to signal clean privileged shutdown via EOF.
                let mut stdin_guard = child.stdin.take();

                let pid = child.id();
                {
                    *active_pid.lock().unwrap() = Some(pid);
                }

                let output_buf = Arc::new(Mutex::new(String::new()));

                let stdout_handle = child.stdout.take().map(|stdout| {
                    let buf = output_buf.clone();
                    let cb = on_event.clone();
                    std::thread::spawn(move || {
                        let mut r = BufReader::new(stdout);
                        let mut raw = Vec::new();
                        while matches!(r.read_until(b'\n', &mut raw), Ok(n) if n > 0) {
                            let line = String::from_utf8_lossy(&raw)
                                .trim_end_matches(['\r', '\n'])
                                .to_string();
                            raw.clear();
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
                        let mut r = BufReader::new(stderr);
                        let mut raw = Vec::new();
                        while matches!(r.read_until(b'\n', &mut raw), Ok(n) if n > 0) {
                            let line = String::from_utf8_lossy(&raw)
                                .trim_end_matches(['\r', '\n'])
                                .to_string();
                            raw.clear();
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
                let mut early_stopped = false;

                loop {
                    if cancel_flag.load(Ordering::SeqCst) {
                        cancelled = true;
                        drop(stdin_guard.take());
                        #[cfg(not(target_os = "linux"))]
                        kill_process_tree_by_pid(pid);
                        break;
                    }

                    if matches!(child.try_wait(), Ok(Some(_)) | Err(_)) {
                        break;
                    }

                    if start.elapsed() >= timeout {
                        early_stopped = true;
                        drop(stdin_guard.take());
                        #[cfg(not(target_os = "linux"))]
                        kill_process_tree_by_pid(pid);
                        break;
                    }

                    std::thread::sleep(Duration::from_millis(250));

                    let snapshot = output_buf.lock().unwrap().clone();
                    found_strategies = extract_zapret2_strategies(&snapshot);

                    if mode == ScanMode::Fast && !found_strategies.is_empty() {
                        early_stopped = true;
                        drop(stdin_guard.take());
                        #[cfg(not(target_os = "linux"))]
                        kill_process_tree_by_pid(pid);
                        break;
                    }
                    if mode == ScanMode::Smart && found_strategies.len() >= 10 {
                        early_stopped = true;
                        drop(stdin_guard.take());
                        #[cfg(not(target_os = "linux"))]
                        kill_process_tree_by_pid(pid);
                        break;
                    }
                }

                drop(stdin_guard.take());
                let exit_status = child.wait().ok();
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

                for s in extract_zapret2_strategies(&final_output) {
                    if !found_strategies.contains(&s) {
                        found_strategies.push(s);
                    }
                }

                if !early_stopped && found_strategies.is_empty() {
                    if let Some(st) = exit_status {
                        if !st.success() {
                            let code = st.code().unwrap_or(-1);
                            #[cfg(target_os = "linux")]
                            if code == 126 {
                                on_event(BlockcheckEvent {
                                    kind: "cancelled".to_string(),
                                    line: Some("Administrator authorization was cancelled (pkexec exit 126).".to_string()),
                                    strategies: Vec::new(),
                                });
                                return Err("BLOCKCHECK_AUTH_CANCELLED".to_string());
                            }
                            let tail: String = final_output
                                .lines()
                                .map(str::trim)
                                .filter(|l| !l.is_empty())
                                .rev()
                                .take(5)
                                .collect::<Vec<_>>()
                                .into_iter()
                                .rev()
                                .collect::<Vec<_>>()
                                .join("\n");
                            let msg = format!("BLOCKCHECK_FAILED:{code}|{tail}");
                            on_event(BlockcheckEvent {
                                kind: "error".to_string(),
                                line: Some(msg.clone()),
                                strategies: Vec::new(),
                            });
                            return Err(msg);
                        }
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

        // Resolve via direct-IP DoH first to bypass ISP DNS poisoning on macOS
        let doh_ip = resolve_ipv4_via_doh(&domain).await;
        if self.cancel_flag.load(Ordering::SeqCst) {
            on_event(BlockcheckEvent {
                kind: "cancelled".to_string(),
                line: None,
                strategies: Vec::new(),
            });
            return Ok(Vec::new());
        }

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
                line: Some(format!("[macOS ByeDPI] Target: {domain} — scanning strategies...")),
                strategies: Vec::new(),
            });

            let ip = doh_ip.or_else(|| {
                (domain.as_str(), 443).to_socket_addrs().ok().and_then(|mut it| {
                    it.find(|a| a.is_ipv4()).map(|a| match a.ip() {
                        std::net::IpAddr::V4(v4) => v4.octets(),
                        _ => [0, 0, 0, 0],
                    })
                })
            });

            let Some(ip) = ip else {
                let msg = format!("[Error] Could not resolve IPv4 for {domain}.");
                on_event(BlockcheckEvent {
                    kind: "error".to_string(),
                    line: Some(msg.clone()),
                    strategies: Vec::new(),
                });
                return Err(msg);
            };

            on_event(BlockcheckEvent {
                kind: "line".to_string(),
                line: Some(format!(
                    "[DNS] {domain} -> {}.{}.{}.{} ({})",
                    ip[0],
                    ip[1],
                    ip[2],
                    ip[3],
                    if doh_ip.is_some() { "DoH" } else { "System" }
                )),
                strategies: Vec::new(),
            });

            let mut found = Vec::new();
            let scan_port: u16 = std::net::TcpListener::bind("127.0.0.1:0")
                .and_then(|l| l.local_addr())
                .map(|a| a.port())
                .unwrap_or(1089);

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
                    scan_port.to_string(),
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
                            line: Some(format!("[{label}] spawn error: {e}")),
                            strategies: Vec::new(),
                        });
                        continue;
                    }
                };

                *active_pid.lock().unwrap() = Some(child.id());
                std::thread::sleep(Duration::from_millis(250));

                let ok = (|| -> Option<bool> {
                    let mut stream = TcpStream::connect_timeout(
                        &std::net::SocketAddr::from(([127, 0, 0, 1], scan_port)),
                        Duration::from_secs(2),
                    )
                    .ok()?;
                    stream.set_read_timeout(Some(Duration::from_secs(3))).ok()?;
                    stream.set_write_timeout(Some(Duration::from_secs(3))).ok()?;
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
                    // Standards-compliant TLS 1.2 ClientHello with SNI, supported_groups, ec_point_formats & signature_algorithms
                    let sni = domain.as_bytes();
                    let sni_ext_len = 5 + sni.len();
                    let mut exts = Vec::with_capacity(64 + sni.len());
                    // server_name (0x0000)
                    exts.extend_from_slice(&[0x00, 0x00]);
                    exts.extend_from_slice(&(sni_ext_len as u16).to_be_bytes());
                    exts.extend_from_slice(&((3 + sni.len()) as u16).to_be_bytes());
                    exts.push(0x00);
                    exts.extend_from_slice(&(sni.len() as u16).to_be_bytes());
                    exts.extend_from_slice(sni);
                    // supported_groups (0x000a): x25519 (0x001d), secp256r1 (0x0017)
                    exts.extend_from_slice(&[0x00, 0x0A, 0x00, 0x06, 0x00, 0x04, 0x00, 0x1D, 0x00, 0x17]);
                    // ec_point_formats (0x000b): uncompressed (0x00)
                    exts.extend_from_slice(&[0x00, 0x0B, 0x00, 0x02, 0x01, 0x00]);
                    // signature_algorithms (0x000d): ecdsa_secp256r1_sha256, rsa_pss_rsae_sha256, rsa_pkcs1_sha256
                    exts.extend_from_slice(&[
                        0x00, 0x0D, 0x00, 0x08, 0x00, 0x06,
                        0x04, 0x03, 0x08, 0x04, 0x04, 0x01,
                    ]);

                    let mut body = Vec::with_capacity(64 + exts.len());
                    body.extend_from_slice(&[0x03, 0x03]);
                    body.extend_from_slice(&[0x42u8; 32]);
                    body.push(0);
                    // TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, TLS_RSA_WITH_AES_128_GCM_SHA256
                    body.extend_from_slice(&[0x00, 0x06, 0xC0, 0x2F, 0xC0, 0x2B, 0x00, 0x9C, 0x01, 0x00]);
                    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
                    body.extend_from_slice(&exts);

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

                if cancel_flag.load(Ordering::SeqCst) {
                    on_event(BlockcheckEvent {
                        kind: "cancelled".to_string(),
                        line: None,
                        strategies: Vec::new(),
                    });
                    return Ok(Vec::new());
                }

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

#[cfg(target_os = "macos")]
async fn resolve_ipv4_via_doh(domain: &str) -> Option<[u8; 4]> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(4))
        .build()
        .ok()?;
    let urls = [
        format!("https://1.1.1.1/dns-query?name={domain}&type=A"),
        format!("https://8.8.8.8/resolve?name={domain}&type=A"),
    ];
    for url in urls {
        let Ok(resp) = client
            .get(&url)
            .header("Accept", "application/dns-json")
            .send()
            .await
        else {
            continue;
        };
        let Ok(json) = resp.json::<serde_json::Value>().await else {
            continue;
        };
        if let Some(answers) = json.get("Answer").and_then(|v| v.as_array()) {
            for ans in answers {
                if ans.get("type").and_then(|v| v.as_u64()) == Some(1) {
                    if let Some(data) = ans.get("data").and_then(|v| v.as_str()) {
                        if let Ok(ip) = data.parse::<std::net::Ipv4Addr>() {
                            return Some(ip.octets());
                        }
                    }
                }
            }
        }
    }
    None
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
    for i in 1..lines.len() {
        if !lines[i].contains("!!!!! AVAILABLE !!!!!") {
            continue;
        }
        let prev = lines[i - 1];
        let prev_lower = prev.to_ascii_lowercase();
        if prev_lower.contains("iana.org") {
            continue;
        }

        let tail = [": winws2 ", ": nfqws2 ", ": dvtws2 "]
            .iter()
            .find_map(|m| prev_lower.find(m).map(|pos| prev[pos + m.len()..].trim()))
            .or_else(|| {
                prev_lower
                    .find("--wf-tcp-out=443")
                    .map(|pos| prev[pos + "--wf-tcp-out=443".len()..].trim())
            });

        if let Some(raw) = tail {
            // Strip any leading WinDivert --wf-* flags injected by blockcheck2.sh; runtime adds global --wf-* flags.
            let stripped: Vec<String> = crate::zapret::split_strategy_tokens(raw)
                .into_iter()
                .filter(|t| !t.starts_with("--wf-"))
                .collect();
            if !stripped.is_empty() {
                let formatted = format_strategy_tokens(stripped);
                if !strategies.contains(&formatted) {
                    strategies.push(formatted);
                }
            }
        }
    }
    strategies
}

pub fn format_strategy_tokens(tokens: Vec<String>) -> String {
    tokens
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

pub fn format_strategy_quotes(raw: &str) -> String {
    format_strategy_tokens(crate::zapret::split_strategy_tokens(raw))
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

    #[test]
    fn extracts_windows_and_linux_strategies_and_skips_iana() {
        let log = "\
- curl_test_https_tls12 ipv4 iana.org : nfqws2 --payload=tls_client_hello --lua-desync=fake:blob=fake_default_tls
!!!!! AVAILABLE !!!!!
- curl_test_https_tls12 ipv4 discord.com : winws2 --wf-tcp-out=443 --lua-init=\"fake_default_tls = tls_mod(fake_default_tls,'rnd')\" --payload=tls_client_hello --lua-desync=multisplit:pos=1,midsld
!!!!! AVAILABLE !!!!!
- curl_test_https_tls13 ipv4 discord.com : nfqws2 --payload=tls_client_hello --lua-desync=fake:blob=fake_default_tls:tcp_md5
!!!!! AVAILABLE !!!!!
";
        let res = extract_zapret2_strategies(log);
        assert_eq!(res.len(), 2);
        assert_eq!(
            res[0],
            r#"--lua-init="fake_default_tls = tls_mod(fake_default_tls,'rnd')" --payload="tls_client_hello" --lua-desync="multisplit:pos=1,midsld""#
        );
        assert_eq!(
            res[1],
            r#"--payload="tls_client_hello" --lua-desync="fake:blob=fake_default_tls:tcp_md5""#
        );
    }
}
