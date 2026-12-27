#[cfg(windows)]
use std::process::{Command, Stdio};

use tracing::info;

#[cfg(windows)]
use crate::service::{scm_delete_service, scm_stop_service};
use crate::zapret::kill_process_tree_by_name;

#[cfg(windows)]
use std::os::windows::process::CommandExt;
#[cfg(windows)]
use crate::zapret::CREATE_NO_WINDOW;

#[cfg(windows)]
fn run_silent(exe: &str, args: &[&str]) {
    let mut cmd = Command::new(exe);
    cmd.args(args)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW);
    let _ = cmd.status();
}

pub fn stop_all_services_and_processes_silently() {
    #[cfg(target_os = "windows")]
    {
        scm_delete_service("ZapretService");
        scm_delete_service("dnscrypt-proxy");

        scm_stop_service("WinDivert");
        scm_stop_service("WinDivert14");
        scm_stop_service("monkey");

        kill_process_tree_by_name("winws2.exe");
        kill_process_tree_by_name("dnscrypt-proxy.exe");
        kill_process_tree_by_name("go-pcap2socks.exe");

        run_silent(
            "powershell.exe",
            &[
                "-NoProfile",
                "-ExecutionPolicy",
                "Bypass",
                "-Command",
                "$idxs = @(); $idxs += Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | Select-Object -ExpandProperty InterfaceIndex; $idxs += Get-NetAdapter | Where-Object { $_.Status -eq 'Up' -and $_.InterfaceDescription -notmatch 'WinDivert|Npcap|Loopback' } | Select-Object -ExpandProperty ifIndex; $idxs | Where-Object { $null -ne $_ } | Select-Object -Unique | ForEach-Object { Set-DnsClientServerAddress -InterfaceIndex $_ -ResetServerAddresses -ErrorAction SilentlyContinue }",
            ],
        );
        run_silent("ipconfig", &["/flushdns"]);
    }

    #[cfg(target_os = "linux")]
    {
        let script = format!(
            "systemctl disable --now zapretdpi-tr.service zapretdpi-dnscrypt.service 2>/dev/null || true; rm -f /etc/systemd/system/zapretdpi-tr.service /etc/systemd/system/zapretdpi-dnscrypt.service; rm -rf /opt/zapretdpi-tr /var/lib/zapretdpi-tr /run/zapretdpi-tr /var/log/zapretdpi-tr; systemctl daemon-reload 2>/dev/null || true; {} pkill -x nfqws2 2>/dev/null || true; pkill -x dnscrypt-proxy 2>/dev/null || true;\n{}",
            crate::zapret::linux_iptables_cleanup_snippet(),
            crate::dns::linux_reset_dhcp_snippet()
        );
        let _ = crate::zapret::run_linux_privileged(&script);
        kill_process_tree_by_name("nfqws2");
        kill_process_tree_by_name("dnscrypt-proxy");
    }

    #[cfg(target_os = "macos")]
    {
        // Unload user LaunchAgent if present
        if let Some(home) = std::env::var_os("HOME") {
            let plist = std::path::PathBuf::from(home)
                .join("Library/LaunchAgents/tr.zapretdpi.byedpi.plist");
            if plist.exists() {
                let _ = std::process::Command::new("launchctl")
                    .args(["unload", "-w", &plist.display().to_string()])
                    .status();
                let _ = std::fs::remove_file(&plist);
            }
        }
        kill_process_tree_by_name("ciadpi");

        // Batch proxy disable + DNS DHCP reset + dnscrypt-proxy stop into a single admin script if needed
        let services = crate::zapret::list_macos_network_services();
        let mut direct_cmds = vec!["FAIL=0".to_string()];
        let mut admin_cmds = Vec::new();
        for svc in &services {
            let q = format!("'{}'", svc.replace('\'', "'\\''"));
            direct_cmds.push(format!("networksetup -setsocksfirewallproxystate {q} off || FAIL=1"));
            direct_cmds.push(format!("networksetup -setdnsservers {q} Empty || FAIL=1"));
            admin_cmds.push(format!("networksetup -setsocksfirewallproxystate {q} off || true"));
            admin_cmds.push(format!("networksetup -setdnsservers {q} Empty || true"));
        }
        direct_cmds.push("exit $FAIL".to_string());

        let has_dnscrypt = crate::zapret::is_process_running_by_name("dnscrypt-proxy")
            || std::path::Path::new(crate::dnscrypt::MACOS_DNSCRYPT_PLIST).exists()
            || std::path::Path::new("/Library/LaunchDaemons/dnscrypt-proxy.plist").exists()
            || std::path::Path::new("/Library/Application Support/ZapretDPI-TR/dnscrypt-proxy").exists();
        let direct_ok = !has_dnscrypt
            && matches!(
                std::process::Command::new("sh")
                    .args(["-c", &direct_cmds.join("; ")])
                    .status(),
                Ok(s) if s.success()
            );

        if direct_ok {
            let _ = std::process::Command::new("sh")
                .args([
                    "-c",
                    "dscacheutil -flushcache || true; killall -HUP mDNSResponder 2>/dev/null || true",
                ])
                .status();
        } else {
            admin_cmds.push(format!(
                "launchctl bootout system '{}' 2>/dev/null || true",
                crate::dnscrypt::MACOS_DNSCRYPT_PLIST
            ));
            admin_cmds.push("launchctl bootout system /Library/LaunchDaemons/dnscrypt-proxy.plist 2>/dev/null || true".to_string());
            admin_cmds.push("'/Library/Application Support/ZapretDPI-TR/dnscrypt-proxy/dnscrypt-proxy' -service stop >/dev/null 2>&1 || true".to_string());
            admin_cmds.push("'/Library/Application Support/ZapretDPI-TR/dnscrypt-proxy/dnscrypt-proxy' -service uninstall >/dev/null 2>&1 || true".to_string());
            admin_cmds.push("pkill -x dnscrypt-proxy 2>/dev/null || true".to_string());
            admin_cmds.push(format!(
                "rm -f '{}' /Library/LaunchDaemons/dnscrypt-proxy.plist 2>/dev/null || true",
                crate::dnscrypt::MACOS_DNSCRYPT_PLIST
            ));
            admin_cmds.push("rm -rf '/Library/Application Support/ZapretDPI-TR/dnscrypt-proxy' 2>/dev/null || true".to_string());
            admin_cmds.push("dscacheutil -flushcache || true".to_string());
            admin_cmds.push("killall -HUP mDNSResponder 2>/dev/null || true".to_string());
            let _ = crate::zapret::run_macos_admin_script(&admin_cmds.join("; "));
        }
        kill_process_tree_by_name("dnscrypt-proxy");
    }

    info!("Stopped all Zapret services and residual processes.");
}

pub async fn deep_cleanup() {
    info!("Running deep system cleanup...");
    tokio::task::spawn_blocking(|| {
        #[cfg(target_os = "windows")]
        {
            for rival in ["GoodbyeDPI", "spoof-dpi", "green-tunnel"] {
                scm_delete_service(rival);
            }

            scm_delete_service("WinDivert");
            scm_delete_service("WinDivert14");

            stop_all_services_and_processes_silently();
        }

        #[cfg(not(target_os = "windows"))]
        {
            stop_all_services_and_processes_silently();
        }
    })
    .await
    .ok();
}
