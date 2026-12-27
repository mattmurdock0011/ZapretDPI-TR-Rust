use std::process::{Command, Stdio};

use tracing::info;

use crate::service::{scm_delete_service, scm_stop_service};
use crate::zapret::kill_process_tree_by_name;

#[cfg(windows)]
use std::os::windows::process::CommandExt;
#[cfg(windows)]
use crate::zapret::CREATE_NO_WINDOW;

fn run_silent(exe: &str, args: &[&str]) {
    let mut cmd = Command::new(exe);
    cmd.args(args)
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    #[cfg(windows)]
    cmd.creation_flags(CREATE_NO_WINDOW);
    let _ = cmd.status();
}

pub fn stop_all_services_and_processes_silently() {
    scm_delete_service("ZapretService");
    scm_delete_service("dnscrypt-proxy");

    scm_stop_service("WinDivert");
    scm_stop_service("WinDivert14");
    scm_stop_service("monkey");

    kill_process_tree_by_name("winws2.exe");
    kill_process_tree_by_name("dnscrypt-proxy.exe");
    kill_process_tree_by_name("go-pcap2socks.exe");

    run_silent("netsh", &["interface", "ip", "set", "dns", "name=*", "source=dhcp"]);
    run_silent("ipconfig", &["/flushdns"]);

    info!("Stopped all Zapret services and residual processes.");
}

pub async fn deep_cleanup() {
    info!("Running deep system cleanup...");
    tokio::task::spawn_blocking(|| {
        for rival in ["GoodbyeDPI", "spoof-dpi", "green-tunnel"] {
            scm_delete_service(rival);
        }

        scm_delete_service("WinDivert");
        scm_delete_service("WinDivert14");

        stop_all_services_and_processes_silently();

        run_silent("netsh", &["interface", "ipv6", "set", "dns", "name=*", "source=dhcp"]);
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
    })
    .await
    .ok();
}
