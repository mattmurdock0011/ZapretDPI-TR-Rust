<div align="center">
  <img src="github.png" width="360" alt="ZapretDPI-TR" />
  <h1>ZapretDPI-TR (Rust)</h1>
  <p><strong>A Rust + Tauri v2 desktop management tool that manages Windows network routing, DPI bypass methods, encrypted DNS, diagnostics, and service cleanup in one place.</strong></p>

  <p>
    <a href="https://github.com/mattmurdock0011/ZapretDPI-TR-Rust/releases/latest"><img src="https://img.shields.io/badge/version-v1.0.2-0078d4?style=flat-square" alt="Version" /></a>
    <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue?style=flat-square" alt="License" /></a>
    <img src="https://img.shields.io/badge/platform-Windows%2010%2F11%20x64-blue?style=flat-square&logo=windows&logoColor=white" alt="Platform" />
    <img src="https://img.shields.io/badge/Rust-2021-dea584?style=flat-square&logo=rust&logoColor=white" alt="Rust" />
    <img src="https://img.shields.io/badge/Tauri-v2%20WebView2-24C8DB?style=flat-square&logo=tauri&logoColor=white" alt="Tauri v2" />
    <a href="https://github.com/mattmurdock0011/ZapretDPI-TR-Rust/releases"><img src="https://img.shields.io/badge/installer-NSIS%20x64-2ea44f?style=flat-square&logo=github&logoColor=white" alt="NSIS" /></a>
  </p>

  <p>
    <strong><a href="README.md">Türkçe</a></strong> • <strong><a href="README.en.md">English</a></strong> • <strong><a href="README.ru.md">Русский</a></strong>
  </p>
</div>

---

Modern, lightweight, zero-runtime-dependency **Windows DPI Bypass & Encrypted DNS Suite** (**Rust / Tauri v2 / Zapret2 LUA**) optimized for Turkish and global ISPs.

This is the Rust + Tauri v2 rewrite of [ZapretDPI-TR (C#/.NET WPF)](https://github.com/mattmurdock0010/ZapretDPI-TR), featuring a compact native binary (`~6.5 MB`), direct Win32 SCM service control, and hardened process/argument handling.

---

## 🌟 Key Features

- ⚡ **Zapret2 (v1.0.9) LUA Core:** Dual-profile architecture (including `Global` Discord + ProtonVPN + Web) with clean global `--lua-init` / `--wf-*` ordering and strict argv tokenization.
- 🛡️ **Advanced Encrypted DNS (DNSCrypt-proxy v2.1.22):** Integrated local encrypted DNS resolver (`127.0.0.1:53`) supporting Cloudflare, Google, Quad9, AdGuard DNSCrypt, and custom `sdns://` stamps with automatic health checks and DNS fallback recovery.
- 🎮 **LAN Sharing (go-pcap2socks):** Route PlayStation, Xbox, Smart TV, and other LAN devices through Zapret DPI bypass via Npcap.
- ⚙️ **Native Windows System Service (SCM):** Registers `winws2.exe` directly via `windows-service` (no external WinSW / .NET wrapper), with Start/Stop control, stale `WinDivert` driver cleanup, and automatic sleep/resume + network reconnection recovery.
- 🔍 **Live DNS & ISP Diagnostics (Blockcheck2):** Real-time DNS poisoning detector, round-trip latency measurements, and integrated Cygwin Blockcheck2 strategy scanner with strict LF handling and PID-tree cleanup.
- 🔄 **One-Click In-App Auto-Update:** Streams the latest NSIS installer from GitHub Releases with a live progress bar, verifies its SHA-256 digest, installs in passive mode, and automatically relaunches the updated app.
- 🌐 **Multi-Language & Accessible Dark UI:** English, Turkish, and Russian; zero-bundler plain HTML/CSS/ES6 JS WebView2 interface with WCAG AA contrast, visible keyboard focus rings, and native `<dialog>` modals.
- 💾 **Full Config Compatibility:** Shares the exact same `C:\ProgramData\ZapretDPI-TR\config\` schema (`config.json`, `custom_profiles.json`, `hostlist.txt`, `excludelist.txt`).

---

## 💻 System Requirements

- Windows 10 / 11 (64-bit)
- Microsoft Edge WebView2 Runtime (built into Windows 11; handled automatically by the NSIS installer on Windows 10)
- Administrator Privileges (for WinDivert kernel packet diversion and Windows SCM access; embedded UAC manifest)

---

## 📦 Build & Package (Rust + Tauri v2 / NSIS)

To compile the release binary and build the NSIS setup installer (`ZapretDPI-TR_1.0.2_x64-setup.exe`):

```powershell
# Release binary + NSIS installer build via npx
npx @tauri-apps/cli@2 build

# or if cargo-tauri is installed:
cargo tauri build

# Run in development mode:
npx @tauri-apps/cli@2 dev
```

Build outputs:
- Native executable: `src-tauri\target\release\zapret-dpi-tr.exe`
- NSIS installer: `src-tauri\target\release\bundle\nsis\ZapretDPI-TR_1.0.2_x64-setup.exe`

---

## 📜 Credits & Open-Source Attributions

This project is powered by open-source technologies:

- **[Zapret & WinWS2](https://github.com/bol-van/zapret)** — Developed by [bol-van](https://github.com/bol-van) (MIT License)  
  *Deep packet inspection bypass core and LUA modules.*
- **[WinDivert](https://github.com/basil00/Divert)** — Developed by [basil00](https://github.com/basil00) & req-q (LGPLv3 / GPLv2)  
  *Windows user-mode packet capture and diversion kernel driver.*
- **[dnscrypt-proxy](https://github.com/DNSCrypt/dnscrypt-proxy)** — Developed by [Frank Denis](https://github.com/jedisct1) and DNSCrypt Team (ISC License)  
  *Flexible DNS proxy with support for DNSCrypt v2 and DNS-over-HTTPS.*
- **[go-pcap2socks](https://github.com/zhxie/go-pcap2socks)** — Developed by [zhxie](https://github.com/zhxie) (MIT License)  
  *Redirect traffic from local network devices to SOCKS/DPI bypass proxy.*
- **[Tauri v2](https://github.com/tauri-apps/tauri)** — Tauri Programme (MIT / Apache-2.0)  
  *Lightweight, secure Rust desktop application framework and NSIS bundler.*

The ZapretDPI-TR-Rust project itself is licensed under the **[MIT License](LICENSE)**.

---

## ⚠️ Disclaimer

This tool is designed for educational purposes, network diagnostics, and digital privacy research. Users are solely responsible for compliance with local regulations.
