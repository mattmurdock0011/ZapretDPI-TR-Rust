<div align="center">
  <img src="github.png" width="360" alt="ZapretDPI-TR" />
  <h1>ZapretDPI-TR (Rust + Android)</h1>
  <p><strong>Кроссплатформенный инструмент обхода DPI (Zapret2 / ByeDPI), шифрованного DNS, диагностики провайдера и управления службами для Windows, Linux, macOS и Android.</strong></p>

  <p>
    <a href="https://github.com/mattmurdock0011/ZapretDPI-TR-Rust/releases/latest"><img src="https://img.shields.io/badge/%D0%B2%D0%B5%D1%80%D1%81%D0%B8%D1%8F-v1.1.1-0078d4?style=flat-square" alt="Версия" /></a>
    <a href="LICENSE"><img src="https://img.shields.io/badge/%D0%BB%D0%B8%D1%86%D0%B5%D0%BD%D0%B7%D0%B8%D1%8F-MIT-blue?style=flat-square" alt="Лицензия" /></a>
    <img src="https://img.shields.io/badge/platform-Windows%20%7C%20Linux%20%7C%20macOS%20%7C%20Android-2ea44f?style=flat-square" alt="Платформа" />
    <img src="https://img.shields.io/badge/Rust-Tauri%20v2-dea584?style=flat-square&logo=rust&logoColor=white" alt="Rust Tauri v2" />
    <img src="https://img.shields.io/badge/Android-Jetpack%20Compose-3DDC84?style=flat-square&logo=android&logoColor=white" alt="Android" />
  </p>

  <p>
    <strong><a href="README.md">Türkçe</a></strong> • <strong><a href="README.en.md">English</a></strong> • <strong><a href="README.ru.md">Русский</a></strong>
  </p>
</div>

---

Современный кроссплатформенный инструмент **обхода DPI и шифрованного DNS** (**Rust / Tauri v2 / Kotlin Jetpack Compose / Zapret2 LUA / ByeDPI**), оптимизированный для провайдеров Турции и мира.

---

## 🌟 Основные возможности

- ⚡ **Нативные движки DPI для каждой ОС:**
  - **Windows x64:** `Zapret2 v1.0.9` (`winws2.exe` + LUA + WinDivert) и прямое управление службой Win32 SCM.
  - **Linux x64 (`.deb` / `.rpm` / `.AppImage`):** `Zapret2 v1.0.9` (`nfqws2` + `iptables`/`ip6tables` NFQUEUE) и изолированные `systemd`-службы в `/opt/zapretdpi-tr` (совместимо с SELinux).
  - **macOS (Apple Silicon и Intel `.dmg`):** Нативно собранный `ByeDPI v0.17.3` (`ciadpi` SOCKS5) + автозапуск `LaunchAgent` и безопасное отключение прокси при выходе.
  - **Android 10+ (подписанный `.apk`, 4 ABI, выравнивание 16KB):** **VPN без Root** (`ByeDPI v0.17.3` JNI + `hev-socks5-tunnel` + локальный UDP/TCP DoH) и **Root** (`Zapret2 v1.0.9` `nfqws2` + `iptables` NFQUEUE + сторожевой таймер очистки правил).
- 🛡️ **Шифрованный DNS (DNSCrypt-proxy v2.1.22 / RFC 8484 DoH):** Cloudflare, Google, Quad9, AdGuard и пользовательские `sdns://` с защитой от утечек IPv4+IPv6 и тестом DNS-спуфинга.
- 🔍 **Автосканер стратегий (Blockcheck2 и сканер ByeDPI/Root):** Подбирает рабочие стратегии с реальной проверкой TLS-рукопожатия.
- 🔄 **Обновления внутри приложения с проверкой SHA-256:** Пассивная установка NSIS на Windows, прямая загрузка и установка APK на Android, автоопределение `.deb`/`.rpm`/`.AppImage`/`.dmg` на Linux и macOS.
- 🎮 **Раздача по LAN (Windows):** Маршрутизация PlayStation, Xbox и Smart TV через `go-pcap2socks` + Npcap.
- 🌐 **Интерфейс на 3 языках:** Русский, турецкий и английский.

---

## 💻 Пакеты и требования

| Платформа | Файл | Примечания |
|---|---|---|
| **Windows 10/11 x64** | `ZapretDPI-TR_1.1.1_x64-setup.exe` | Права администратора (встроенный UAC-манифест) и WebView2. |
| **Linux x64** | `.deb` / `.rpm` / `.AppImage` | Требуются `iptables`, `pkexec` (`polkit`) и `curl` (для Blockcheck2). |
| **macOS 11+ (arm64 / x64)** | `macos-aarch64.dmg` / `macos-x64.dmg` | Снятие карантина с неподписанного DMG: `xattr -cr /Applications/ZapretDPI-TR.app` |
| **Android 10+ (API 29+)** | `ZapretDPI-TR_1.1.1_android.apk` | VPN без Root работает везде; Root-режим требует Magisk/KernelSU + `xt_NFQUEUE`. |

---

## 📦 Сборка из исходников

```powershell
# Десктоп (Rust + Tauri v2)
npx @tauri-apps/cli@2 build

# Android (Kotlin + Jetpack Compose + NDK 27 CMake)
cd android
.\gradlew.bat assembleRelease
```

---

## 📜 Лицензии и благодарности

- **[Zapret2 (`winws2` / `nfqws2`)](https://github.com/bol-van/zapret2)** — [bol-van](https://github.com/bol-van) (MIT License)
- **[ByeDPI (`ciadpi`)](https://github.com/hufrea/byedpi)** — [hufrea](https://github.com/hufrea) (MIT License)
- **[hev-socks5-tunnel](https://github.com/heiher/hev-socks5-tunnel)** — [heiher](https://github.com/heiher) (MIT License)
- **[WinDivert](https://github.com/basil00/Divert)** — [basil00](https://github.com/basil00) (LGPLv3 / GPLv2)
- **[dnscrypt-proxy](https://github.com/DNSCrypt/dnscrypt-proxy)** — Frank Denis & DNSCrypt Team (ISC License)
- **[go-pcap2socks](https://github.com/zhxie/go-pcap2socks)** — [zhxie](https://github.com/zhxie) (MIT License)
- **[Tauri v2](https://github.com/tauri-apps/tauri)** — Tauri Programme (MIT / Apache-2.0)

Проект ZapretDPI-TR-Rust распространяется под лицензией **[MIT License](LICENSE)**.

---

## ⚠️ Отказ от ответственности

Инструмент предназначен для сетевой диагностики и исследований цифровой приватности. Пользователи несут ответственность за соблюдение местного законодательства.
