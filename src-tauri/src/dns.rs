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
        let first = detect_primary_dns_server();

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
        if first.starts_with("192.168.")
            || first.starts_with("10.")
            || first.starts_with("172.")
            || first == "127.0.0.53"
        {
            return ("Otomatik (DHCP / Router)".to_string(), false);
        }
        (format!("DNS ({first})"), false)
    }

    pub async fn set_google_dns(&self) {
        self.set_dns_servers(&["8.8.8.8", "8.8.4.4"]).await;
    }

    pub async fn set_adguard_dns(&self) {
        self.set_dns_servers(&["94.140.14.14", "94.140.15.15"]).await;
    }

    pub async fn set_cloudflare_dns(&self) {
        self.set_dns_servers(&["1.1.1.1", "1.0.0.1"]).await;
    }

    pub async fn set_quad9_dns(&self) {
        self.set_dns_servers(&["9.9.9.9", "149.112.112.112"]).await;
    }

    pub async fn set_localhost_dns(&self) {
        #[cfg(target_os = "windows")]
        {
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

        #[cfg(not(target_os = "windows"))]
        {
            self.set_dns_servers(&["127.0.0.1"]).await;
        }
    }

    pub async fn reset_to_dhcp(&self) {
        #[cfg(target_os = "windows")]
        {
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

        #[cfg(target_os = "linux")]
        {
            tokio::task::spawn_blocking(|| {
                let _ = crate::zapret::run_linux_privileged(linux_reset_dhcp_snippet());
            })
            .await
            .ok();
        }

        #[cfg(target_os = "macos")]
        {
            tokio::task::spawn_blocking(|| {
                apply_macos_dns_servers("Empty");
            })
            .await
            .ok();
        }
    }

    async fn set_dns_servers(&self, servers: &[&'static str]) {
        #[cfg(target_os = "windows")]
        {
            let formatted = servers
                .iter()
                .map(|s| format!("'{s}'"))
                .collect::<Vec<_>>()
                .join(", ");
            let script = format!(
                r#"
$idxs = @()
$idxs += Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | Select-Object -ExpandProperty InterfaceIndex
$idxs += Get-NetAdapter | Where-Object {{ $_.Status -eq 'Up' -and $_.InterfaceDescription -notmatch 'WinDivert|Npcap|Loopback' }} | Select-Object -ExpandProperty ifIndex
$idxs | Where-Object {{ $null -ne $_ }} | Select-Object -Unique | ForEach-Object {{ Set-DnsClientServerAddress -InterfaceIndex $_ -ServerAddresses {formatted} -ErrorAction SilentlyContinue }}
ipconfig /flushdns | Out-Null
"#
            );
            tokio::task::spawn_blocking(move || {
                let _ = run_powershell(&script);
            })
            .await
            .ok();
        }

        #[cfg(target_os = "linux")]
        {
            let script = linux_set_dns_snippet(servers);
            tokio::task::spawn_blocking(move || {
                let _ = crate::zapret::run_linux_privileged(&script);
            })
            .await
            .ok();
        }

        #[cfg(target_os = "macos")]
        {
            let srvs = servers.join(" ");
            tokio::task::spawn_blocking(move || {
                apply_macos_dns_servers(&srvs);
            })
            .await
            .ok();
        }
    }
}

#[cfg(target_os = "linux")]
pub fn linux_reset_dhcp_snippet() -> &'static str {
    r#"
APPLIED=0
if command -v nmcli >/dev/null 2>&1; then
  nmcli -t -f NAME,TYPE connection show --active | while IFS=: read -r CON TYPE; do
    case "$TYPE" in
      802-3-ethernet|802-11-wireless|gsm|cdma)
        nmcli connection modify "$CON" ipv4.ignore-auto-dns no ipv4.dns "" ipv6.ignore-auto-dns no ipv6.dns "" 2>/dev/null || true
        nmcli connection up "$CON" >/dev/null 2>&1 || true
        ;;
    esac
  done
  APPLIED=1
fi
if [ -e /etc/resolv.conf.zapretdpi.bak ] || [ -L /etc/resolv.conf.zapretdpi.bak ]; then
  mv -f /etc/resolv.conf.zapretdpi.bak /etc/resolv.conf 2>/dev/null || true
elif [ "$APPLIED" -eq 0 ] && [ -e /run/systemd/resolve/stub-resolv.conf ]; then
  ln -sf /run/systemd/resolve/stub-resolv.conf /etc/resolv.conf 2>/dev/null || true
fi
if command -v resolvectl >/dev/null 2>&1; then
  resolvectl flush-caches 2>/dev/null || true
fi
"#
}

#[cfg(target_os = "linux")]
pub fn linux_set_dns_snippet(servers: &[&str]) -> String {
    let joined = servers.join(" ");
    let resolv_lines = servers
        .iter()
        .map(|s| format!("nameserver {s}"))
        .collect::<Vec<_>>()
        .join("\\n");
    format!(
        r#"
FOUND_NM=0
if command -v nmcli >/dev/null 2>&1; then
  if nmcli -t -f TYPE connection show --active | grep -Eq '^(802-3-ethernet|802-11-wireless|gsm|cdma)$'; then
    FOUND_NM=1
    nmcli -t -f NAME,TYPE connection show --active | while IFS=: read -r CON TYPE; do
      case "$TYPE" in
        802-3-ethernet|802-11-wireless|gsm|cdma)
          nmcli connection modify "$CON" ipv4.ignore-auto-dns yes ipv4.dns "{joined}" ipv6.ignore-auto-dns yes ipv6.dns "" 2>/dev/null || true
          nmcli connection up "$CON" >/dev/null 2>&1 || true
          ;;
      esac
    done
  fi
fi
if [ "$FOUND_NM" -eq 0 ]; then
  if [ ! -e /etc/resolv.conf.zapretdpi.bak ] && [ ! -L /etc/resolv.conf.zapretdpi.bak ]; then
    cp -a /etc/resolv.conf /etc/resolv.conf.zapretdpi.bak 2>/dev/null || true
  fi
  rm -f /etc/resolv.conf
  printf '{resolv_lines}\n' > /etc/resolv.conf
fi
command -v resolvectl >/dev/null 2>&1 && resolvectl flush-caches 2>/dev/null || true
"#
    )
}

#[cfg(target_os = "macos")]
pub fn macos_set_dns_admin_snippet(servers: &str) -> String {
    let services = crate::zapret::list_macos_network_services();
    if services.is_empty() {
        return "dscacheutil -flushcache || true; killall -HUP mDNSResponder 2>/dev/null || true".to_string();
    }
    let mut cmds: Vec<String> = services
        .iter()
        .map(|s| {
            let q = format!("'{}'", s.replace('\'', "'\\''"));
            format!("networksetup -setdnsservers {q} {servers} || true")
        })
        .collect();
    cmds.push("dscacheutil -flushcache || true".to_string());
    cmds.push("killall -HUP mDNSResponder 2>/dev/null || true".to_string());
    cmds.join("; ")
}

#[cfg(target_os = "macos")]
fn apply_macos_dns_servers(servers: &str) {
    let services = crate::zapret::list_macos_network_services();
    if services.is_empty() {
        return;
    }
    let mut direct_cmds = vec!["FAIL=0".to_string()];
    for s in &services {
        let q = format!("'{}'", s.replace('\'', "'\\''"));
        direct_cmds.push(format!("networksetup -setdnsservers {q} {servers} || FAIL=1"));
    }
    direct_cmds.push("exit $FAIL".to_string());
    let direct_script = direct_cmds.join("; ");
    let direct = Command::new("sh").args(["-c", &direct_script]).status();
    if matches!(direct, Ok(st) if st.success()) {
        let _ = Command::new("sh")
            .args(["-c", "dscacheutil -flushcache || true; killall -HUP mDNSResponder 2>/dev/null || true"])
            .status();
    } else {
        let admin_script = macos_set_dns_admin_snippet(servers);
        let _ = crate::zapret::run_macos_admin_script(&admin_script);
    }
}

fn detect_primary_dns_server() -> Option<String> {
    #[cfg(target_os = "windows")]
    {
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
        if trimmed.starts_with('[') {
            serde_json::from_str::<Vec<String>>(trimmed)
                .ok()
                .and_then(|v| v.into_iter().next())
        } else if trimmed.starts_with('"') {
            serde_json::from_str::<String>(trimmed).ok()
        } else if !trimmed.is_empty() {
            Some(trimmed.lines().next().unwrap_or("").trim().to_string())
        } else {
            None
        }
    }

    #[cfg(target_os = "linux")]
    {
        if let Ok(out) = Command::new("resolvectl").arg("dns").output() {
            let txt = String::from_utf8_lossy(&out.stdout);
            for line in txt.lines() {
                if let Some((_, rest)) = line.split_once(':') {
                    for tok in rest.split_whitespace() {
                        if tok.contains('.') && !tok.starts_with("127.0.0.53") {
                            return Some(tok.to_string());
                        }
                    }
                }
            }
        }
        if let Ok(txt) = std::fs::read_to_string("/etc/resolv.conf") {
            for line in txt.lines() {
                let l = line.trim();
                if let Some(ip) = l.strip_prefix("nameserver ") {
                    let ip = ip.trim();
                    if !ip.is_empty() {
                        return Some(ip.to_string());
                    }
                }
            }
        }
        None
    }

    #[cfg(target_os = "macos")]
    {
        for svc in crate::zapret::list_macos_network_services() {
            if let Ok(out) = Command::new("networksetup")
                .args(["-getdnsservers", &svc])
                .output()
            {
                let txt = String::from_utf8_lossy(&out.stdout);
                if let Some(line) = txt.lines().next() {
                    let l = line.trim();
                    if !l.is_empty() && !l.contains("There aren't any DNS Servers") {
                        return Some(l.to_string());
                    }
                }
            }
        }
        if let Ok(out) = Command::new("scutil").arg("--dns").output() {
            let txt = String::from_utf8_lossy(&out.stdout);
            for line in txt.lines() {
                let l = line.trim();
                if let Some(pos) = l.find("nameserver[0] : ") {
                    return Some(l[pos + 16..].trim().to_string());
                }
            }
        }
        None
    }
}

#[cfg(windows)]
pub fn run_powershell(script: &str) -> String {
    let mut cmd = Command::new("powershell.exe");
    cmd.args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", script])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW);

    match cmd.output() {
        Ok(out) => String::from_utf8_lossy(&out.stdout).to_string(),
        Err(_) => String::new(),
    }
}

#[cfg(not(windows))]
#[allow(dead_code)]
pub fn run_powershell(_script: &str) -> String {
    String::new()
}
