use std::net::ToSocketAddrs;
use std::process::{Command, Stdio};
use std::time::Instant;

use crate::config::ConfigService;
use crate::models::{DnsDiagnosticResult, DnsDomainCheck};

#[cfg(windows)]
use std::os::windows::process::CommandExt;
#[cfg(windows)]
use crate::zapret::CREATE_NO_WINDOW;

const TEST_DOMAINS: &[&str] = &["updates.discord.com", "discord.gg", "roblox.com"];
const TT_POISON_PREFIX: &str = "195.175.";

#[derive(Clone)]
pub struct DnsManager {
    config: ConfigService,
}

impl DnsManager {
    pub fn new(config: ConfigService) -> Self {
        Self { config }
    }

    pub async fn run_live_diagnostic(&self) -> DnsDiagnosticResult {
        tokio::task::spawn_blocking(|| {
            let total_start = Instant::now();
            let mut poisoned = false;
            let mut successful_tests = 0usize;
            let mut checks = Vec::with_capacity(TEST_DOMAINS.len());

            for domain in TEST_DOMAINS {
                let d_start = Instant::now();
                match (*domain, 443).to_socket_addrs() {
                    Ok(addrs) => {
                        let elapsed_ms = d_start.elapsed().as_millis() as u64;
                        let ips: Vec<String> = {
                            let mut seen = Vec::new();
                            for a in addrs {
                                let ip = a.ip().to_string();
                                if !seen.contains(&ip) {
                                    seen.push(ip);
                                }
                            }
                            seen
                        };

                        let domain_poisoned = ips
                            .iter()
                            .any(|ip| ip.starts_with(TT_POISON_PREFIX) || ip == "0.0.0.0");
                        if domain_poisoned {
                            poisoned = true;
                        } else if !ips.is_empty() {
                            successful_tests += 1;
                        }

                        checks.push(DnsDomainCheck {
                            domain: (*domain).to_string(),
                            ips,
                            elapsed_ms,
                            poisoned: domain_poisoned,
                            error: None,
                        });
                    }
                    Err(e) => {
                        let elapsed_ms = d_start.elapsed().as_millis() as u64;
                        // Unresolved DNS (e.g. offline computer) is NOT ISP IP poisoning.
                        checks.push(DnsDomainCheck {
                            domain: (*domain).to_string(),
                            ips: Vec::new(),
                            elapsed_ms,
                            poisoned: false,
                            error: Some(e.to_string()),
                        });
                    }
                }
            }

            DnsDiagnosticResult {
                is_poisoned: poisoned,
                elapsed_ms: total_start.elapsed().as_millis() as u64,
                successful_tests,
                total_tests: TEST_DOMAINS.len(),
                checks,
            }
        })
        .await
        .unwrap_or(DnsDiagnosticResult {
            is_poisoned: false,
            elapsed_ms: 0,
            successful_tests: 0,
            total_tests: TEST_DOMAINS.len(),
            checks: Vec::new(),
        })
    }

    pub fn get_current_dns_summary(&self, is_dnscrypt_running: bool) -> (String, bool) {
        let script = r#"
$idx = Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | Sort-Object RouteMetric, InterfaceMetric | Select-Object -First 1 -ExpandProperty InterfaceIndex
if ($null -eq $idx) {
  $idx = Get-NetAdapter | Where-Object { $_.Status -eq 'Up' -and $_.InterfaceDescription -notmatch 'WinDivert|Npcap|Loopback' } | Select-Object -First 1 -ExpandProperty ifIndex
}
if ($null -ne $idx) {
  $addr = (Get-DnsClientServerAddress -InterfaceIndex $idx -AddressFamily IPv4 -ErrorAction SilentlyContinue).ServerAddresses
  if ($addr) { $addr | ConvertTo-Json -Compress }
}
"#;
        let out = run_powershell(script);
        let trimmed = out.trim();

        let first = if trimmed.starts_with('[') {
            serde_json::from_str::<Vec<String>>(trimmed)
                .ok()
                .and_then(|v| v.into_iter().next())
        } else if trimmed.starts_with('"') {
            serde_json::from_str::<String>(trimmed).ok()
        } else if !trimmed.is_empty() {
            Some(trimmed.lines().next().unwrap_or("").trim().to_string())
        } else {
            None
        };

        let Some(first) = first.filter(|s| !s.is_empty()) else {
            return ("Otomatik (DHCP)".to_string(), false);
        };

        if first == "127.0.0.1" || first == "::1" {
            if !is_dnscrypt_running {
                return ("127.0.0.1 (DNSCrypt!)".to_string(), true);
            }
            let conf = self.config.load_config();
            let raw = if conf.dnscrypt_server.trim().is_empty() {
                "Google".to_string()
            } else {
                conf.dnscrypt_server
            };
            let display = match raw.to_ascii_lowercase().as_str() {
                "google" => "Google",
                "cloudflare" => "Cloudflare",
                "quad9" => "Quad9",
                "adguard-dnscrypt" | "adguard" => "AdGuard",
                _ => raw.as_str(),
            };
            return (format!("DNSCrypt ({display})"), false);
        }
        if first.starts_with("8.8.") {
            return ("Google DNS (8.8.8.8)".to_string(), false);
        }
        if first.starts_with("1.1.1.") || first.starts_with("1.0.0.") {
            return ("Cloudflare (1.1.1.1)".to_string(), false);
        }
        if first.starts_with("94.140.") {
            return ("AdGuard DNS (94.140...)".to_string(), false);
        }
        if first.starts_with("9.9.9.") || first.starts_with("149.112.") {
            return ("Quad9 DNS".to_string(), false);
        }
        if first.starts_with("192.168.") || first.starts_with("10.") || first.starts_with("172.") {
            return ("Otomatik (DHCP / Router)".to_string(), false);
        }
        (format!("DNS ({first})"), false)
    }

    pub async fn set_google_dns(&self) {
        self.set_dns_servers("'8.8.8.8', '8.8.4.4'").await;
    }

    pub async fn set_adguard_dns(&self) {
        self.set_dns_servers("'94.140.14.14', '94.140.15.15'").await;
    }

    pub async fn set_cloudflare_dns(&self) {
        self.set_dns_servers("'1.1.1.1', '1.0.0.1'").await;
    }

    pub async fn set_quad9_dns(&self) {
        self.set_dns_servers("'9.9.9.9', '149.112.112.112'").await;
    }

    pub async fn set_localhost_dns(&self) {
        // Apply IPv4 and IPv6 separately so adapters with IPv6 disabled still receive 127.0.0.1.
        let script = r#"
$idxs = @()
$idxs += Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | Select-Object -ExpandProperty InterfaceIndex
$idxs += Get-NetAdapter | Where-Object { $_.Status -eq 'Up' -and $_.InterfaceDescription -notmatch 'WinDivert|Npcap|Loopback' } | Select-Object -ExpandProperty ifIndex
$idxs | Where-Object { $null -ne $_ } | Select-Object -Unique | ForEach-Object {
  Set-DnsClientServerAddress -InterfaceIndex $_ -ServerAddresses '127.0.0.1' -ErrorAction SilentlyContinue
  Set-DnsClientServerAddress -InterfaceIndex $_ -ServerAddresses '::1' -ErrorAction SilentlyContinue
}
ipconfig /flushdns | Out-Null
"#;
        tokio::task::spawn_blocking(move || {
            let _ = run_powershell(script);
        })
        .await
        .ok();
    }

    pub async fn reset_to_dhcp(&self) {
        let script = r#"
$idxs = @()
$idxs += Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | Select-Object -ExpandProperty InterfaceIndex
$idxs += Get-NetAdapter | Where-Object { $_.Status -eq 'Up' -and $_.InterfaceDescription -notmatch 'WinDivert|Npcap|Loopback' } | Select-Object -ExpandProperty ifIndex
$idxs | Where-Object { $null -ne $_ } | Select-Object -Unique | ForEach-Object { Set-DnsClientServerAddress -InterfaceIndex $_ -ResetServerAddresses -ErrorAction SilentlyContinue }
ipconfig /flushdns | Out-Null
"#;
        tokio::task::spawn_blocking(move || {
            let _ = run_powershell(script);
        })
        .await
        .ok();
    }

    async fn set_dns_servers(&self, servers: &'static str) {
        let script = format!(
            r#"
$idxs = @()
$idxs += Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | Select-Object -ExpandProperty InterfaceIndex
$idxs += Get-NetAdapter | Where-Object {{ $_.Status -eq 'Up' -and $_.InterfaceDescription -notmatch 'WinDivert|Npcap|Loopback' }} | Select-Object -ExpandProperty ifIndex
$idxs | Where-Object {{ $null -ne $_ }} | Select-Object -Unique | ForEach-Object {{ Set-DnsClientServerAddress -InterfaceIndex $_ -ServerAddresses {servers} -ErrorAction SilentlyContinue }}
ipconfig /flushdns | Out-Null
"#
        );
        tokio::task::spawn_blocking(move || {
            let _ = run_powershell(&script);
        })
        .await
        .ok();
    }
}

pub fn run_powershell(script: &str) -> String {
    let mut cmd = Command::new("powershell.exe");
    cmd.args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", script])
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    #[cfg(windows)]
    cmd.creation_flags(CREATE_NO_WINDOW);

    match cmd.output() {
        Ok(out) => String::from_utf8_lossy(&out.stdout).to_string(),
        Err(_) => String::new(),
    }
}
