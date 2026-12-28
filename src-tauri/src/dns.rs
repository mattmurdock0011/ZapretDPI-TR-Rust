use std::net::ToSocketAddrs;
use std::process::Command;
#[cfg(windows)]
use std::process::Stdio;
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

                        let domain_poisoned = ips.iter().any(|ip| is_poisoned_ip(ip));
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
            return ("DHCP".to_string(), false);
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
            let raw_lower = raw.to_ascii_lowercase();
            if raw_lower.starts_with("sdns://") {
                return ("DNSCrypt_Custom".to_string(), false);
            }
            let display = match raw_lower.as_str() {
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
        if is_local_router_dns(&first) {
            return ("DHCP_ROUTER".to_string(), false);
        }
        (format!("DNS ({first})"), false)
    }

    pub async fn set_google_dns(&self) -> Result<(), String> {
        self.set_dns_servers(&["8.8.8.8", "8.8.4.4"], &["2001:4860:4860::8888", "2001:4860:4860::8844"]).await
    }

    pub async fn set_adguard_dns(&self) -> Result<(), String> {
        self.set_dns_servers(&["94.140.14.14", "94.140.15.15"], &["2a10:50c0::ad1:ff", "2a10:50c0::ad2:ff"]).await
    }

    pub async fn set_cloudflare_dns(&self) -> Result<(), String> {
        self.set_dns_servers(&["1.1.1.1", "1.0.0.1"], &["2606:4700:4700::1111", "2606:4700:4700::1001"]).await
    }

    pub async fn set_quad9_dns(&self) -> Result<(), String> {
        self.set_dns_servers(&["9.9.9.9", "149.112.112.112"], &["2620:fe::fe", "2620:fe::9"]).await
    }

    pub async fn set_localhost_dns(&self) -> Result<(), String> {
        #[cfg(target_os = "windows")]
        {
            let set_v6 = if crate::dnscrypt::is_ipv6_loopback_available() {
                "try { Set-DnsClientServerAddress -InterfaceIndex $i -ServerAddresses '::1' -ErrorAction Stop } catch {}"
            } else {
                ""
            };
            let script = format!(
                r#"
$ErrorActionPreference = 'Stop'
$idxs = @()
$idxs += Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | Select-Object -ExpandProperty InterfaceIndex
$idxs += Get-NetAdapter | Where-Object {{ $_.Status -eq 'Up' -and $_.InterfaceDescription -notmatch 'WinDivert|Npcap|Loopback' }} | Select-Object -ExpandProperty ifIndex
$unique = @($idxs | Where-Object {{ $null -ne $_ }} | Select-Object -Unique)
if ($unique.Count -eq 0) {{ throw 'No active network interface found' }}
$ok = 0
foreach ($i in $unique) {{
  try {{
    Set-DnsClientServerAddress -InterfaceIndex $i -ResetServerAddresses -ErrorAction SilentlyContinue
    Set-DnsClientServerAddress -InterfaceIndex $i -ServerAddresses '127.0.0.1' -ErrorAction Stop
    {set_v6}
    $ok++
  }} catch {{}}
}}
if ($ok -eq 0) {{ throw 'Failed to apply 127.0.0.1 DNS on active interfaces' }}
ipconfig /flushdns | Out-Null
"#
            );
            tokio::task::spawn_blocking(move || run_powershell_checked(&script))
                .await
                .map_err(|e| e.to_string())??;
            Ok(())
        }

        #[cfg(not(target_os = "windows"))]
        {
            self.set_dns_servers(&["127.0.0.1"], &[]).await
        }
    }

    pub async fn reset_to_dhcp(&self) -> Result<(), String> {
        #[cfg(target_os = "windows")]
        {
            let script = r#"
$ErrorActionPreference = 'Stop'
$idxs = @()
$idxs += Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | Select-Object -ExpandProperty InterfaceIndex
$idxs += Get-NetAdapter | Where-Object { $_.Status -eq 'Up' -and $_.InterfaceDescription -notmatch 'WinDivert|Npcap|Loopback' } | Select-Object -ExpandProperty ifIndex
$unique = @($idxs | Where-Object { $null -ne $_ } | Select-Object -Unique)
if ($unique.Count -eq 0) { throw 'No active network interface found' }
$ok = 0
foreach ($i in $unique) {
  try { Set-DnsClientServerAddress -InterfaceIndex $i -ResetServerAddresses -ErrorAction Stop; $ok++ } catch {}
}
if ($ok -eq 0) { throw 'Failed to reset DNS on active interfaces' }
ipconfig /flushdns | Out-Null
"#;
            tokio::task::spawn_blocking(move || run_powershell_checked(script))
                .await
                .map_err(|e| e.to_string())??;
            Ok(())
        }

        #[cfg(target_os = "linux")]
        {
            tokio::task::spawn_blocking(|| {
                crate::zapret::run_linux_privileged(linux_reset_dhcp_snippet()).map(|_| ())
            })
            .await
            .map_err(|e| e.to_string())?
        }

        #[cfg(target_os = "macos")]
        {
            tokio::task::spawn_blocking(|| apply_macos_dns_servers("Empty"))
                .await
                .map_err(|e| e.to_string())?
        }
    }

    async fn set_dns_servers(&self, servers_v4: &[&'static str], servers_v6: &[&'static str]) -> Result<(), String> {
        #[cfg(target_os = "windows")]
        {
            let formatted_v4 = servers_v4
                .iter()
                .map(|s| format!("'{s}'"))
                .collect::<Vec<_>>()
                .join(", ");
            let v6_stmt = if servers_v6.is_empty() {
                String::new()
            } else {
                let formatted_v6 = servers_v6
                    .iter()
                    .map(|s| format!("'{s}'"))
                    .collect::<Vec<_>>()
                    .join(", ");
                format!(
                    "try {{ Set-DnsClientServerAddress -InterfaceIndex $i -ServerAddresses {formatted_v6} -ErrorAction Stop }} catch {{}}"
                )
            };
            // Always reset both IPv4 & IPv6 DNS via PowerShell first (replaces invalid `netsh ... name=*` wildcard),
            // then apply IPv4 (and IPv6 if provided) cleanly per active interface.
            let script = format!(
                r#"
$ErrorActionPreference = 'Stop'
$idxs = @()
$idxs += Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | Select-Object -ExpandProperty InterfaceIndex
$idxs += Get-NetAdapter | Where-Object {{ $_.Status -eq 'Up' -and $_.InterfaceDescription -notmatch 'WinDivert|Npcap|Loopback' }} | Select-Object -ExpandProperty ifIndex
$unique = @($idxs | Where-Object {{ $null -ne $_ }} | Select-Object -Unique)
if ($unique.Count -eq 0) {{ throw 'No active network interface found' }}
$ok = 0
foreach ($i in $unique) {{
  try {{
    Set-DnsClientServerAddress -InterfaceIndex $i -ResetServerAddresses -ErrorAction SilentlyContinue
    Set-DnsClientServerAddress -InterfaceIndex $i -ServerAddresses {formatted_v4} -ErrorAction Stop
    {v6_stmt}
    $ok++
  }} catch {{}}
}}
if ($ok -eq 0) {{ throw 'Failed to apply DNS servers on active interfaces' }}
ipconfig /flushdns | Out-Null
"#
            );
            tokio::task::spawn_blocking(move || run_powershell_checked(&script))
                .await
                .map_err(|e| e.to_string())??;
            Ok(())
        }

        #[cfg(target_os = "linux")]
        {
            let _ = servers_v6;
            let script = linux_set_dns_snippet(servers_v4);
            tokio::task::spawn_blocking(move || {
                crate::zapret::run_linux_privileged(&script).map(|_| ())
            })
            .await
            .map_err(|e| e.to_string())?
        }

        #[cfg(target_os = "macos")]
        {
            let _ = servers_v6;
            let srvs = servers_v4.join(" ");
            tokio::task::spawn_blocking(move || apply_macos_dns_servers(&srvs))
                .await
                .map_err(|e| e.to_string())?
        }
    }
}

fn is_poisoned_ip(ip_str: &str) -> bool {
    if ip_str.starts_with(TT_POISON_PREFIX) {
        return true;
    }
    let Ok(addr) = ip_str.parse::<std::net::IpAddr>() else {
        return false;
    };
    match addr {
        std::net::IpAddr::V4(v4) => {
            let [a, b, ..] = v4.octets();
            v4.is_unspecified()
                || v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || (a == 100 && (64..=127).contains(&b)) // RFC 6598 CGNAT block pages
        }
        std::net::IpAddr::V6(v6) => {
            v6.is_unspecified() || v6.is_loopback()
        }
    }
}

fn is_local_router_dns(ip_str: &str) -> bool {
    if ip_str == "127.0.0.53" {
        return true;
    }
    let Ok(std::net::IpAddr::V4(v4)) = ip_str.parse::<std::net::IpAddr>() else {
        return false;
    };
    v4.is_private() || v4.is_link_local()
}

#[cfg(target_os = "linux")]
pub fn linux_reset_dhcp_snippet() -> &'static str {
    r#"
APPLIED=0
if command -v nmcli >/dev/null 2>&1; then
  nmcli -t -f UUID,DEVICE,TYPE connection show --active | while IFS=: read -r CON_UUID DEV TYPE; do
    case "$TYPE" in
      802-3-ethernet|802-11-wireless|gsm|cdma)
        nmcli connection modify uuid "$CON_UUID" ipv4.ignore-auto-dns no ipv4.dns "" 2>/dev/null || true
        nmcli connection modify uuid "$CON_UUID" ipv6.ignore-auto-dns no ipv6.dns "" 2>/dev/null || true
        if [ -n "$DEV" ]; then
          nmcli device reapply "$DEV" >/dev/null 2>&1 || nmcli connection up uuid "$CON_UUID" >/dev/null 2>&1 || true
        else
          nmcli connection up uuid "$CON_UUID" >/dev/null 2>&1 || true
        fi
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
    nmcli -t -f UUID,DEVICE,TYPE connection show --active | while IFS=: read -r CON_UUID DEV TYPE; do
      case "$TYPE" in
        802-3-ethernet|802-11-wireless|gsm|cdma)
          nmcli connection modify uuid "$CON_UUID" ipv4.ignore-auto-dns yes ipv4.dns "{joined}" 2>/dev/null || true
          nmcli connection modify uuid "$CON_UUID" ipv6.ignore-auto-dns yes ipv6.dns "" 2>/dev/null || true
          if [ -n "$DEV" ]; then
            nmcli device reapply "$DEV" >/dev/null 2>&1 || nmcli connection up uuid "$CON_UUID" >/dev/null 2>&1 || true
          else
            nmcli connection up uuid "$CON_UUID" >/dev/null 2>&1 || true
          fi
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
fn apply_macos_dns_servers(servers: &str) -> Result<(), String> {
    let services = crate::zapret::list_macos_network_services();
    if services.is_empty() {
        return Ok(());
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
        Ok(())
    } else {
        let admin_script = macos_set_dns_admin_snippet(servers);
        crate::zapret::run_macos_admin_script(&admin_script)
    }
}

fn detect_primary_dns_server() -> Option<String> {
    #[cfg(target_os = "windows")]
    {
        detect_primary_dns_server_windows_native()
    }

    #[cfg(target_os = "linux")]
    {
        // Read /etc/resolv.conf first so hosts where Zapret wrote `nameserver 127.0.0.1` directly
        // (without NetworkManager) report the active resolver instead of stale systemd-resolved DHCP DNS.
        let mut resolv_is_stub = false;
        if let Ok(txt) = std::fs::read_to_string("/etc/resolv.conf") {
            for line in txt.lines() {
                let l = line.split('#').next().unwrap_or("").trim();
                let mut parts = l.split_whitespace();
                if parts.next() == Some("nameserver") {
                    if let Some(ip) = parts.next() {
                        if ip == "127.0.0.53" || ip == "127.0.0.54" {
                            resolv_is_stub = true;
                            break;
                        }
                        return Some(ip.to_string());
                    }
                }
            }
        } else {
            resolv_is_stub = true;
        }
        if resolv_is_stub {
            if let Ok(out) = Command::new("resolvectl").arg("dns").output() {
                let txt = String::from_utf8_lossy(&out.stdout);
                for line in txt.lines() {
                    if let Some((_, rest)) = line.split_once(':') {
                        for tok in rest.split_whitespace() {
                            if tok.contains('.') && !tok.starts_with("127.0.0.53") && !tok.starts_with("127.0.0.54") {
                                return Some(tok.to_string());
                            }
                        }
                    }
                }
            }
        }
        None
    }

    #[cfg(target_os = "macos")]
    {
        // Query `scutil --dns` first (single fast subprocess reflecting the real active primary resolver).
        if let Ok(out) = Command::new("scutil").arg("--dns").output() {
            let txt = String::from_utf8_lossy(&out.stdout);
            // Parse only unscoped default resolver blocks (stop before `for scoped queries` and
            // skip domain-specific split-DNS blocks that have a `domain :` entry).
            let mut in_resolver = false;
            let mut has_domain = false;
            let mut first_v4: Option<String> = None;
            let mut first_v6: Option<String> = None;
            for line in txt.lines() {
                let l = line.trim();
                if l.starts_with("DNS configuration (for scoped queries)") {
                    break;
                }
                if l.starts_with("resolver #") {
                    if in_resolver && !has_domain {
                        if let Some(ip) = first_v4.or(first_v6) {
                            return Some(ip);
                        }
                    }
                    in_resolver = true;
                    has_domain = false;
                    first_v4 = None;
                    first_v6 = None;
                    continue;
                }
                if !in_resolver {
                    continue;
                }
                if l.split_once(':').is_some_and(|(k, _)| k.trim() == "domain") {
                    has_domain = true;
                    continue;
                }
                if let Some(rest) = l.strip_prefix("nameserver[") {
                    if let Some((_, val)) = rest.split_once("] : ") {
                        let raw_ip = val.trim().split('%').next().unwrap_or("").trim();
                        if let Ok(addr) = raw_ip.parse::<std::net::IpAddr>() {
                            match addr {
                                std::net::IpAddr::V4(_) if first_v4.is_none() => {
                                    first_v4 = Some(addr.to_string());
                                }
                                std::net::IpAddr::V6(_) if first_v6.is_none() => {
                                    first_v6 = Some(addr.to_string());
                                }
                                _ => {}
                            }
                        }
                    }
                }
            }
            if in_resolver && !has_domain {
                if let Some(ip) = first_v4.or(first_v6) {
                    return Some(ip);
                }
            }
        }
        for svc in crate::zapret::list_macos_network_services() {
            if let Ok(out) = Command::new("networksetup")
                .args(["-getdnsservers", &svc])
                .output()
            {
                let txt = String::from_utf8_lossy(&out.stdout);
                if let Some(line) = txt.lines().next() {
                    let l = line.trim();
                    if l.parse::<std::net::IpAddr>().is_ok() {
                        return Some(l.to_string());
                    }
                }
            }
        }
        None
    }
}

/// Native Win32 DNS server detection via `iphlpapi.dll` (`GetBestInterface` + `GetAdaptersAddresses`).
/// Runs in <1 ms with zero subprocesses (eliminates the 1.2–4s `powershell.exe` stall per poll).
#[cfg(target_os = "windows")]
fn detect_primary_dns_server_windows_native() -> Option<String> {
    use std::mem::size_of;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::ptr::null_mut;
    use windows_sys::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, ERROR_SUCCESS};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetAdaptersAddresses, GetBestInterface, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_FRIENDLY_NAME,
        GAA_FLAG_SKIP_MULTICAST, GAA_FLAG_SKIP_UNICAST, IF_TYPE_SOFTWARE_LOOPBACK,
        IP_ADAPTER_ADDRESSES_LH,
    };
    use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;
    use windows_sys::Win32::Networking::WinSock::{
        AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR_IN, SOCKADDR_IN6,
    };

    unsafe {
        let mut best_if: u32 = 0;
        let has_best = GetBestInterface(0x0808_0808u32, &mut best_if) == 0;

        let flags = GAA_FLAG_SKIP_UNICAST
            | GAA_FLAG_SKIP_ANYCAST
            | GAA_FLAG_SKIP_MULTICAST
            | GAA_FLAG_SKIP_FRIENDLY_NAME;

        // Back buffer with Vec<u64> for guaranteed 8-byte alignment required by IP_ADAPTER_ADDRESSES_LH.
        let mut buf_len: u32 = 16 * 1024;
        let mut buf = vec![0u64; (buf_len as usize).div_ceil(size_of::<u64>())];
        let mut rc = ERROR_BUFFER_OVERFLOW;
        for _ in 0..3 {
            rc = GetAdaptersAddresses(
                AF_UNSPEC as u32,
                flags,
                null_mut(),
                buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH,
                &mut buf_len,
            );
            if rc != ERROR_BUFFER_OVERFLOW {
                break;
            }
            buf.resize((buf_len as usize).div_ceil(size_of::<u64>()), 0);
        }
        if rc != ERROR_SUCCESS || (buf_len as usize) < size_of::<IP_ADAPTER_ADDRESSES_LH>() {
            return None;
        }

        let extract_first_dns = |adapter: &IP_ADAPTER_ADDRESSES_LH| -> Option<String> {
            let mut dns = adapter.FirstDnsServerAddress;
            let mut fallback_v6: Option<String> = None;
            while !dns.is_null() {
                let sa = (*dns).Address.lpSockaddr;
                let sa_len = (*dns).Address.iSockaddrLength as usize;
                if !sa.is_null() {
                    if (*sa).sa_family == AF_INET && sa_len >= size_of::<SOCKADDR_IN>() {
                        let sin = std::ptr::read_unaligned(sa as *const SOCKADDR_IN);
                        let b = sin.sin_addr.S_un.S_un_b;
                        let ip = Ipv4Addr::new(b.s_b1, b.s_b2, b.s_b3, b.s_b4);
                        if !ip.is_unspecified() {
                            return Some(ip.to_string());
                        }
                    } else if (*sa).sa_family == AF_INET6
                        && sa_len >= size_of::<SOCKADDR_IN6>()
                        && fallback_v6.is_none()
                    {
                        let sin6 = std::ptr::read_unaligned(sa as *const SOCKADDR_IN6);
                        let ip6 = Ipv6Addr::from(sin6.sin6_addr.u.Byte);
                        let segs = ip6.segments();
                        // Skip Windows stateless site-local sentinel addresses fec0:0:0:ffff::1/2/3.
                        let is_win_sentinel = segs[0] == 0xfec0
                            && segs[1] == 0
                            && segs[2] == 0
                            && segs[3] == 0xffff
                            && segs[4] == 0
                            && segs[5] == 0
                            && segs[6] == 0
                            && (1..=3).contains(&segs[7]);
                        if !ip6.is_unspecified() && !is_win_sentinel {
                            fallback_v6 = Some(ip6.to_string());
                        }
                    }
                }
                dns = (*dns).Next;
            }
            fallback_v6
        };

        let mut fallback_dns: Option<String> = None;
        let mut cur = buf.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
        while !cur.is_null() {
            let adapter = &*cur;
            let if_idx = adapter.Anonymous1.Anonymous.IfIndex;
            if adapter.OperStatus == IfOperStatusUp && adapter.IfType != IF_TYPE_SOFTWARE_LOOPBACK {
                if has_best && if_idx == best_if {
                    if let Some(ip) = extract_first_dns(adapter) {
                        return Some(ip);
                    }
                }
                if fallback_dns.is_none() {
                    let desc = if adapter.Description.is_null() {
                        String::new()
                    } else {
                        let mut len = 0usize;
                        while *adapter.Description.add(len) != 0 {
                            len += 1;
                        }
                        String::from_utf16_lossy(std::slice::from_raw_parts(adapter.Description, len))
                            .to_ascii_lowercase()
                    };
                    if !desc.contains("windivert")
                        && !desc.contains("npcap")
                        && !desc.contains("loopback")
                    {
                        fallback_dns = extract_first_dns(adapter);
                    }
                }
            }
            cur = adapter.Next;
        }
        fallback_dns
    }
}

#[cfg(windows)]
pub fn run_powershell_checked(script: &str) -> Result<String, String> {
    let mut cmd = Command::new("powershell.exe");
    cmd.args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", script])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .creation_flags(CREATE_NO_WINDOW);

    let out = cmd
        .output()
        .map_err(|e| format!("Failed to invoke powershell.exe: {e}"))?;
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    if out.status.success() {
        Ok(stdout)
    } else {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        Err(if stderr.is_empty() {
            format!("PowerShell exited with {:?}", out.status.code())
        } else {
            stderr
        })
    }
}

#[cfg(windows)]
pub fn run_powershell(script: &str) -> String {
    run_powershell_checked(script).unwrap_or_default()
}

#[cfg(not(windows))]
#[allow(dead_code)]
pub fn run_powershell(_script: &str) -> String {
    String::new()
}
