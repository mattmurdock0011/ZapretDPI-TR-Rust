<div align="center">
  <img src="github.png" width="360" alt="ZapretDPI-TR" />
  <h1>ZapretDPI-TR (Rust + Android)</h1>
  <p><strong>Windows, Linux, macOS ve Android üzerinde ağ yönlendirme, DPI aşımı (Zapret2 / ByeDPI), şifreli DNS ve otomatik ISS analizini tek yerden yöneten çoklu platform açık kaynak araç.</strong></p>

  <p>
    <a href="https://github.com/mattmurdock0011/ZapretDPI-TR-Rust/releases/latest"><img src="https://img.shields.io/badge/s%C3%BCr%C3%BCm-v1.1.6-0078d4?style=flat-square" alt="Sürüm" /></a>
    <a href="LICENSE"><img src="https://img.shields.io/badge/lisans-MIT-blue?style=flat-square" alt="Lisans" /></a>
    <img src="https://img.shields.io/badge/platform-Windows%20%7C%20Linux%20%7C%20macOS%20%7C%20Android-2ea44f?style=flat-square" alt="Platform" />
    <img src="https://img.shields.io/badge/Rust-Tauri%20v2-dea584?style=flat-square&logo=rust&logoColor=white" alt="Rust Tauri v2" />
    <img src="https://img.shields.io/badge/Android-Jetpack%20Compose-3DDC84?style=flat-square&logo=android&logoColor=white" alt="Android" />
  </p>

  <p>
    <strong><a href="README.md">Türkçe</a></strong> • <strong><a href="README.en.md">English</a></strong> • <strong><a href="README.ru.md">Русский</a></strong>
  </p>
</div>

---

Türkiye ISS'leri (Türk Telekom, Superonline, Vodafone, Turkcell vb.) için optimize edilmiş, sıfır harici runtime bağımlılıklı, yüksek performanslı **Çoklu Platform DPI Aşım & Şifreli DNS Paketi** (**Rust / Tauri v2 / Kotlin Jetpack Compose / Zapret2 LUA / ByeDPI**).

---

## 🌟 Öne Çıkan Özellikler

- ⚡ **Çoklu Platform DPI Çekirdekleri:**
  - **Windows x64:** `Zapret2 v1.0.9` (`winws2.exe` + LUA + WinDivert) ve doğrudan yerel Win32 SCM servis yönetimi.
  - **Linux x64 (`.deb` / `.rpm` / `.AppImage`):** `Zapret2 v1.0.9` (`nfqws2` + `iptables`/`ip6tables` NFQUEUE) ve root izole `/opt/zapretdpi-tr` `systemd` servisleri.
  - **macOS (Apple Silicon & Intel `.dmg`):** Yerel derlenmiş `ByeDPI v0.17.3` (`ciadpi` SOCKS5) + `LaunchAgent` otomatik başlatma.
  - **Android 10+ (İmzalı `.apk`, 4 ABI, 16KB uyumlu):** **Rootsuz VPN** (`ByeDPI v0.17.3` JNI + `hev-socks5-tunnel` + Yerel UDP/TCP DoH) ve **Root** (`Zapret2 v1.0.9` `nfqws2` + `iptables` NFQUEUE + süreç bekçisi).
- 🛡️ **Şifreli DNS (DNSCrypt-proxy v2.1.22 / RFC 8484 DoH):** ISS kaynaklı DNS zehirlenmesine karşı Cloudflare, Google, Quad9, AdGuard ve özel `sdns://` desteği, IPv4+IPv6 DNS koruması ve canlı zehirlenme testi.
- 🔍 **Otomatik ISS Strateji Tarayıcısı (Blockcheck2 & ByeDPI/Root Tarayıcı):** Gerçek doğrulanmış TLS el sıkışması ile ISS'nizde çalışan stratejiyi otomatik bulur ve tek tıkla uygular.
- 🔄 **Uygulama İçi Güncelleme & SHA-256 Doğrulama:** Windows'ta tek tıkla pasif NSIS kurulumu, Android'de doğrudan APK indirme/SHA-256 doğrulama/kurulum, Linux/macOS'ta otomatik paket algılama ve açma.
- 🎮 **Ağ Paylaşımı (LAN Share — Windows):** PlayStation, Xbox ve Akıllı TV gibi cihazlar için `go-pcap2socks` + Npcap yönlendirme.
- 🌐 **Çoklu Dil & Erişilebilir Arayüz:** Türkçe, İngilizce ve Rusça desteği.

---

## 💻 Platform Kurulum & Gereksinimler

| Platform | Paket | Notlar |
|---|---|---|
| **Windows 10/11 x64** | `ZapretDPI-TR_1.1.6_x64-setup.exe` | Yönetici yetkisi (UAC manifesti dahildir) ve WebView2. |
| **Linux x64** | `.deb` / `.rpm` / `.AppImage` | `iptables`, `pkexec` (`polkit`) ve `curl` (Blockcheck2 için) gerekir. |
| **macOS 11+ (arm64 / x64)** | `macos-aarch64.dmg` / `macos-x64.dmg` | İmzalanmamış DMG karantinasını kaldırmak için: `xattr -cr /Applications/ZapretDPI-TR.app` |
| **Android 10+ (API 29+)** | `ZapretDPI-TR_1.1.6_android.apk` | Rootsuz VPN tüm cihazlarda; Root modu Magisk/KernelSU + `xt_NFQUEUE` ile çalışır. |

---

## 📦 Kaynaktan Derleme

```powershell
# Masaüstü (Rust + Tauri v2)
npx @tauri-apps/cli@2 build

# Android (Kotlin + Jetpack Compose + NDK 27 CMake)
cd android
.\gradlew.bat assembleRelease
```

---

## 📜 Lisans ve Açık Kaynak Teşekkürleri

- **[Zapret2 (`winws2` / `nfqws2`)](https://github.com/bol-van/zapret2)** — [bol-van](https://github.com/bol-van) (MIT License)
- **[ByeDPI (`ciadpi`)](https://github.com/hufrea/byedpi)** — [hufrea](https://github.com/hufrea) (MIT License)
- **[hev-socks5-tunnel](https://github.com/heiher/hev-socks5-tunnel)** — [heiher](https://github.com/heiher) (MIT License)
- **[WinDivert](https://github.com/basil00/Divert)** — [basil00](https://github.com/basil00) (LGPLv3 / GPLv2)
- **[dnscrypt-proxy](https://github.com/DNSCrypt/dnscrypt-proxy)** — Frank Denis & DNSCrypt Team (ISC License)
- **[go-pcap2socks](https://github.com/zhxie/go-pcap2socks)** — [zhxie](https://github.com/zhxie) (MIT License)
- **[Tauri v2](https://github.com/tauri-apps/tauri)** — Tauri Programme (MIT / Apache-2.0)

ZapretDPI-TR-Rust **[MIT Lisansı](LICENSE)** altında dağıtılmaktadır.

---

## ⚠️ Sorumluluk Reddi

Bu araç ağ analizi, dijital gizlilik ve sansüre karşı araştırma amacıyla geliştirilmiştir. Kullanıcılar yerel mevzuatlara uygunluktan kendileri sorumludur.
