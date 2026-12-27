<div align="center">
  <img src="github.png" width="360" alt="ZapretDPI-TR" />
  <h1>ZapretDPI-TR (Rust)</h1>
  <p><strong>Инструмент на базе Rust + Tauri v2 для управления маршрутизацией, методами обхода DPI, шифрованным DNS, диагностикой и очисткой служб Windows в одном месте.</strong></p>

  <p>
    <a href="https://github.com/mattmurdock0011/ZapretDPI-TR-Rust/releases/latest"><img src="https://img.shields.io/badge/%D0%B2%D0%B5%D1%80%D1%81%D0%B8%D1%8F-v1.0.2-0078d4?style=flat-square" alt="Версия" /></a>
    <a href="LICENSE"><img src="https://img.shields.io/badge/%D0%BB%D0%B8%D1%86%D0%B5%D0%BD%D0%B7%D0%B8%D1%8F-MIT-blue?style=flat-square" alt="Лицензия" /></a>
    <img src="https://img.shields.io/badge/platform-Windows%2010%2F11%20x64-blue?style=flat-square&logo=windows&logoColor=white" alt="Платформа" />
    <img src="https://img.shields.io/badge/Rust-2021-dea584?style=flat-square&logo=rust&logoColor=white" alt="Rust" />
    <img src="https://img.shields.io/badge/Tauri-v2%20WebView2-24C8DB?style=flat-square&logo=tauri&logoColor=white" alt="Tauri v2" />
    <a href="https://github.com/mattmurdock0011/ZapretDPI-TR-Rust/releases"><img src="https://img.shields.io/badge/%D1%83%D1%81%D1%82%D0%B0%D0%BD%D0%BE%D0%B2%D1%89%D0%B8%D0%BA-NSIS%20x64-2ea44f?style=flat-square&logo=github&logoColor=white" alt="NSIS" /></a>
  </p>

  <p>
    <strong><a href="README.md">Türkçe</a></strong> • <strong><a href="README.en.md">English</a></strong> • <strong><a href="README.ru.md">Русский</a></strong>
  </p>
</div>

---

Современный легкий автономный инструмент **обхода DPI и зашифрованного DNS для Windows** (**Rust / Tauri v2 / Zapret2 LUA**) без внешних зависимостей .NET.

Реализация проекта [ZapretDPI-TR (C#/.NET WPF)](https://github.com/mattmurdock0010/ZapretDPI-TR) на Rust + Tauri v2 с компактным нативным бинарным файлом (`~6.5 МБ`), прямым управлением службами через Win32 SCM и повышенной надежностью запуска процессов.

---

## 🌟 Основные возможности

- ⚡ **Ядро Zapret2 (v1.0.9) LUA:** Двухпрофильная архитектура (включая `Global` Discord + ProtonVPN + Web) с корректным глобальным порядком `--lua-init` / `--wf-*` и чистой токенизацией аргументов.
- 🛡️ **Зашифрованный DNS (DNSCrypt-proxy v2.1.22):** Локальный резолвер (`127.0.0.1:53`) с поддержкой Cloudflare, Google, Quad9, AdGuard DNSCrypt и пользовательских `sdns://`, автопроверкой состояния и аварийным откатом DNS.
- 🎮 **Раздача по локальной сети (LAN):** Маршрутизация трафика PlayStation, Xbox, Smart TV и других устройств через обход DPI с помощью `go-pcap2socks` и Npcap.
- ⚙️ **Системная служба Windows (SCM):** Прямая регистрация `winws2.exe` через `windows-service` без внешней обертки WinSW / .NET, с управлением запуском/остановкой, очисткой зависшего драйвера `WinDivert` и автовосстановлением после сна/переподключения сети.
- 🔍 **Живая диагностика DNS и блокировок (Blockcheck2):** Проверка DNS-спуфинга в реальном времени, замер задержки и встроенный сканер Blockcheck2 (Cygwin) с защитой LF и очисткой дерева PID.
- 🔄 **Автообновление в один клик:** Загружает установщик NSIS из GitHub Releases прямо в приложении с полосой прогресса, проверяет SHA-256, устанавливает в пассивном режиме и автоматически перезапускает обновленную версию.
- 🌐 **Многоязычный и доступный темный интерфейс:** Русский, английский и турецкий языки; чистый HTML/CSS/ES6 JS на WebView2 с контрастностью WCAG AA, видимым фокусом клавиатуры и нативными диалогами `<dialog>`.
- 💾 **Полная совместимость конфигураций:** Использует ту же директорию `C:\ProgramData\ZapretDPI-TR\config\` (`config.json`, `custom_profiles.json`, `hostlist.txt`, `excludelist.txt`).

---

## 💻 Системные требования

- Windows 10 / 11 (64-bit)
- Microsoft Edge WebView2 Runtime (встроен в Windows 11; на Windows 10 установщик NSIS проверяет его автоматически)
- Права администратора (для драйвера WinDivert и служб SCM; встроенный UAC-манифест)

---

## 📦 Сборка и создание установщика (Rust + Tauri v2 / NSIS)

Для компиляции и создания установочного пакета (`ZapretDPI-TR_1.0.2_x64-setup.exe`):

```powershell
# Сборка release + NSIS через npx
npx @tauri-apps/cli@2 build

# или если установлен cargo-tauri:
cargo tauri build

# Запуск в режиме разработки:
npx @tauri-apps/cli@2 dev
```

Результаты сборки:
- Нативный исполняемый файл: `src-tauri\target\release\zapret-dpi-tr.exe`
- Установщик NSIS: `src-tauri\target\release\bundle\nsis\ZapretDPI-TR_1.0.2_x64-setup.exe`

---

## 📜 Лицензии и благодарности (Credits & Attributions)

Проект использует следующие открытые разработки:

- **[Zapret & WinWS2](https://github.com/bol-van/zapret)** — Разработчик: [bol-van](https://github.com/bol-van) (MIT License)  
  *Ядро обхода блокировок DPI и модули LUA.*
- **[WinDivert](https://github.com/basil00/Divert)** — Разработчики: [basil00](https://github.com/basil00) & req-q (LGPLv3 / GPLv2)  
  *Драйвер захвата и модификации сетевых пакетов в режиме пользователя Windows.*
- **[dnscrypt-proxy](https://github.com/DNSCrypt/dnscrypt-proxy)** — Разработчики: [Frank Denis](https://github.com/jedisct1) и команда DNSCrypt (ISC License)  
  *Клиент зашифрованного DNS с поддержкой DNSCrypt v2 и DoH.*
- **[go-pcap2socks](https://github.com/zhxie/go-pcap2socks)** — Разработчик: [zhxie](https://github.com/zhxie) (MIT License)  
  *Инструмент перенаправления трафика устройств локальной сети в прокси.*
- **[Tauri v2](https://github.com/tauri-apps/tauri)** — Tauri Programme (MIT / Apache-2.0)  
  *Легкий и безопасный фреймворк десктопных приложений на Rust и сборщик NSIS.*

Проект ZapretDPI-TR-Rust распространяется под лицензией **[MIT License](LICENSE)**.

---

## ⚠️ Отказ от ответственности (Disclaimer)

Инструмент разработан исключительно для образовательных целей, сетевой диагностики и исследований в области цифровой приватности. Пользователи самостоятельно несут ответственность за соблюдение местного законодательства.
