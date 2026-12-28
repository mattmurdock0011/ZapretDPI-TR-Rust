<div align="center">
  <img src="github.png" width="360" alt="ZapretDPI-TR" />
  <h1>ZapretDPI-TR (Rust + Android)</h1>
  <p><strong>Cross-platform DPI bypass (Zapret2 / ByeDPI), encrypted DNS, ISP diagnostics, and service management suite for Windows, Linux, macOS, and Android.</strong></p>

  <p>
    <a href="https://github.com/mattmurdock0011/ZapretDPI-TR-Rust/releases/latest"><img src="https://img.shields.io/badge/version-v1.1.3-0078d4?style=flat-square" alt="Version" /></a>
    <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue?style=flat-square" alt="License" /></a>
    <img src="https://img.shields.io/badge/platform-Windows%20%7C%20Linux%20%7C%20macOS%20%7C%20Android-2ea44f?style=flat-square" alt="Platform" />
    <img src="https://img.shields.io/badge/Rust-Tauri%20v2-dea584?style=flat-square&logo=rust&logoColor=white" alt="Rust Tauri v2" />
    <img src="https://img.shields.io/badge/Android-Jetpack%20Compose-3DDC84?style=flat-square&logo=android&logoColor=white" alt="Android" />
  </p>

  <p>
    <strong><a href="README.md">Türkçe</a></strong> • <strong><a href="README.en.md">English</a></strong> • <strong><a href="README.ru.md">Русский</a></strong>
  </p>
</div>

---

Modern, zero-runtime-dependency **Cross-Platform DPI Bypass & Encrypted DNS Suite** (**Rust / Tauri v2 / Kotlin Jetpack Compose / Zapret2 LUA / ByeDPI**) tuned for Turkish and global ISPs.

---

## 🌟 Key Features

- ⚡ **Native Per-Platform DPI Engines:**
  - **Windows x64:** `Zapret2 v1.0.9` (`winws2.exe` + LUA + WinDivert) with native Win32 SCM service management.
  - **Linux x64 (`.deb` / `.rpm` / `.AppImage`):** `Zapret2 v1.0.9` (`nfqws2` + `iptables`/`ip6tables` NFQUEUE) with root-isolated `/opt/zapretdpi-tr` `systemd` units (SELinux-compatible).
  - **macOS (Apple Silicon & Intel `.dmg`):** Natively compiled `ByeDPI v0.17.3` (`ciadpi` SOCKS5) + `LaunchAgent` auto-start and safe proxy teardown on exit.
  - **Android 10+ (Signed `.apk`, 4 ABIs, 16KB aligned):** **Rootless VPN** (`ByeDPI v0.17.3` JNI + `hev-socks5-tunnel` + Local UDP/TCP DoH) and **Root** (`Zapret2 v1.0.9` `nfqws2` + `iptables` NFQUEUE + orphan cleanup watchdog).
- 🛡️ **Encrypted DNS (DNSCrypt-proxy v2.1.22 / RFC 8484 DoH):** Cloudflare, Google, Quad9, AdGuard, and custom `sdns://` support with IPv4+IPv6 DNS leak protection and live DNS poisoning diagnostics.
- 🔍 **Automated ISP Strategy Scanner (Blockcheck2 & ByeDPI/Root Scanner):** Finds working DPI bypass presets via verified TLS handshakes and applies them in one click.
- 🔄 **In-App Updates with SHA-256 Verification:** Silent passive NSIS updates on Windows, direct APK download + SHA-256 verification + install on Android, and smart `.deb`/`.rpm`/`.AppImage`/`.dmg` handling on Linux & macOS.
- 🎮 **LAN Sharing (Windows):** Route PlayStation, Xbox, and Smart TV devices through Zapret via `go-pcap2socks` + Npcap.
- 🌐 **Multi-Language UI:** Turkish, English, and Russian.

---

## 💻 Platform Packages & Requirements

| Platform | Package | Notes |
|---|---|---|
| **Windows 10/11 x64** | `ZapretDPI-TR_1.1.3_x64-setup.exe` | Administrator privileges (embedded UAC manifest) & WebView2. |
| **Linux x64** | `.deb` / `.rpm` / `.AppImage` | Requires `iptables`, `pkexec` (`polkit`), and `curl` (for Blockcheck2). |
| **macOS 11+ (arm64 / x64)** | `macos-aarch64.dmg` / `macos-x64.dmg` | To clear unsigned DMG quarantine: `xattr -cr /Applications/ZapretDPI-TR.app` |
| **Android 10+ (API 29+)** | `ZapretDPI-TR_1.1.3_android.apk` | Rootless VPN works everywhere; Root mode uses Magisk/KernelSU + `xt_NFQUEUE`. |

---

## 📦 Building from Source

```powershell
# Desktop (Rust + Tauri v2)
npx @tauri-apps/cli@2 build

# Android (Kotlin + Jetpack Compose + NDK 27 CMake)
cd android
.\gradlew.bat assembleRelease
```

---

## 📜 Credits & Open-Source Attributions

- **[Zapret2 (`winws2` / `nfqws2`)](https://github.com/bol-van/zapret2)** — [bol-van](https://github.com/bol-van) (MIT License)
- **[ByeDPI (`ciadpi`)](https://github.com/hufrea/byedpi)** — [hufrea](https://github.com/hufrea) (MIT License)
- **[hev-socks5-tunnel](https://github.com/heiher/hev-socks5-tunnel)** — [heiher](https://github.com/heiher) (MIT License)
- **[WinDivert](https://github.com/basil00/Divert)** — [basil00](https://github.com/basil00) (LGPLv3 / GPLv2)
- **[dnscrypt-proxy](https://github.com/DNSCrypt/dnscrypt-proxy)** — Frank Denis & DNSCrypt Team (ISC License)
- **[go-pcap2socks](https://github.com/zhxie/go-pcap2socks)** — [zhxie](https://github.com/zhxie) (MIT License)
- **[Tauri v2](https://github.com/tauri-apps/tauri)** — Tauri Programme (MIT / Apache-2.0)

ZapretDPI-TR-Rust is licensed under the **[MIT License](LICENSE)**.

---

## ⚠️ Disclaimer

This tool is intended for educational purposes, network diagnostics, and digital privacy research. Users are responsible for compliance with local laws.
