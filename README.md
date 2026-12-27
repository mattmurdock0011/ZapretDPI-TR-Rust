<div align="center">
  <img src="github.png" width="360" alt="ZapretDPI-TR" />
  <h1>ZapretDPI-TR (Rust)</h1>
  <p><strong>Windows üzerindeki ağ yönlendirme, DPI yöntemleri, onarım işlemleri ve servis temizliğini tek yerden yöneten Rust + Tauri v2 masaüstü yönetim aracı.</strong></p>

  <p>
    <a href="https://github.com/mattmurdock0011/ZapretDPI-TR-Rust/releases/latest"><img src="https://img.shields.io/badge/s%C3%BCr%C3%BCm-v1.0.2-0078d4?style=flat-square" alt="Sürüm" /></a>
    <a href="LICENSE"><img src="https://img.shields.io/badge/lisans-MIT-blue?style=flat-square" alt="Lisans" /></a>
    <img src="https://img.shields.io/badge/platform-Windows%2010%2F11%20x64-blue?style=flat-square&logo=windows&logoColor=white" alt="Platform" />
    <img src="https://img.shields.io/badge/Rust-2021-dea584?style=flat-square&logo=rust&logoColor=white" alt="Rust" />
    <img src="https://img.shields.io/badge/Tauri-v2%20WebView2-24C8DB?style=flat-square&logo=tauri&logoColor=white" alt="Tauri v2" />
    <a href="https://github.com/mattmurdock0011/ZapretDPI-TR-Rust/releases"><img src="https://img.shields.io/badge/kurulum-NSIS%20x64-2ea44f?style=flat-square&logo=github&logoColor=white" alt="NSIS" /></a>
  </p>

  <p>
    <strong><a href="README.md">Türkçe</a></strong> • <strong><a href="README.en.md">English</a></strong> • <strong><a href="README.ru.md">Русский</a></strong>
  </p>
</div>

---

Türkiye ISS'leri (Türk Telekom, Superonline, Vodafone, Turkcell vb.) için optimize edilmiş, sıfır harici runtime bağımlılıklı, yüksek performanslı **Windows DPI Aşım & Şifreli DNS Aracı** (**Rust / Tauri v2 / Zapret2 LUA**).

Orijinal [ZapretDPI-TR (C#/.NET WPF)](https://github.com/mattmurdock0010/ZapretDPI-TR) projesinin daha hafif ikili boyutu (`~6.5 MB` yerel `.exe`), doğrudan Win32 SCM servis yönetimi ve geliştirilmiş süreç güvenliğiyle Rust + Tauri v2 yeniden yazımıdır.

---

## 🌟 Öne Çıkan Özellikler

- ⚡ **Zapret2 (v1.0.9) LUA Çekirdeği:** Çift profil mimarisi (`Global` Discord + ProtonVPN + Web dahil) ve global `--lua-init` / `--wf-*` sıralamasıyla bozulmayan kararlı desync paket kuralları.
- 🛡️ **Gelişmiş Şifreli DNS (DNSCrypt-proxy v2.1.22):** ISS kaynaklı DNS zehirlenmesine karşı Cloudflare, Google, Quad9, AdGuard DNSCrypt ve özel `sdns://` desteği (`127.0.0.1:53`), otomatik sağlık kontrolü ve DNS fallback kurtarma.
- 🎮 **Ağ Paylaşımı (LAN Share):** PlayStation, Xbox, Akıllı TV gibi konsol ve ağdaki diğer cihazların Zapret üzerinden DPI aşımı yapabilmesi için `go-pcap2socks` + Npcap desteği.
- ⚙️ **Yerel Windows Sistem Servisi (SCM):** Harici WinSW / .NET sarmalayıcısı olmadan doğrudan `winws2.exe`'yi `windows-service` crate'i ile SCM servisi olarak kuran, başlatan ve durduran yapı; takılı `WinDivert` sürücü temizliği ve uyku/uyanma sonrası otomatik kurtarma.
- 🔍 **Canlı DNS & ISS Analizi (Blockcheck2):** Gerçek zamanlı DNS zehirlenme testi, gecikme (ms) ölçümü ve kesin LF satır sonlu + PID ağacı temizlikli dahili Blockcheck2 ISS strateji tarayıcısı.
- 🔄 **Tek Tıkla Otomatik Güncelleme:** GitHub Releases'tan kurulum paketini uygulama içinde canlı ilerleme çubuğuyla indirir, SHA-256 doğrulamasını yapar, sessiz/pasif kurar ve yeni sürümü otomatik yeniden başlatır.
- 🌐 **Çoklu Dil & Erişilebilir Koyu Arayüz:** Türkçe, İngilizce ve Rusça; sıfır bundler bağımlılıklı saf HTML/CSS/ES6 JS, WCAG AA kontrastlı, klavye odak halkalı ve yerel `<dialog>` pencereli modern WebView2 arayüzü.
- 💾 **Tam Yapılandırma Uyumluluğu:** Mevcut `C:\ProgramData\ZapretDPI-TR\config\` (`config.json`, `custom_profiles.json`, `hostlist.txt`, `excludelist.txt`) dosyalarıyla birebir uyumludur.

---

## 💻 Sistem Gereksinimleri

- Windows 10 / 11 (64-bit)
- Microsoft Edge WebView2 Runtime (Windows 11'de yerleşik gelir; Windows 10'da NSIS kurulumu otomatik kontrol eder)
- Yönetici Yetkisi (WinDivert sürücüsü ve Windows SCM servis erişimi için; UAC manifesti dahildir)

---

## 📦 Derleme & Paketleme (Rust + Tauri v2 / NSIS)

Projeyi derlemek ve NSIS kurulum paketi (`ZapretDPI-TR_1.0.2_x64-setup.exe`) oluşturmak için:

```powershell
# Release derlemesi + NSIS kurulum paketi (npx ile)
npx @tauri-apps/cli@2 build

# veya cargo-tauri kuruluysa:
cargo tauri build

# Geliştirme modunda çalıştırmak için:
npx @tauri-apps/cli@2 dev
```

Üretilen çıktılar:
- Yerel yürütülebilir dosya: `src-tauri\target\release\zapret-dpi-tr.exe`
- NSIS kurulum paketi: `src-tauri\target\release\bundle\nsis\ZapretDPI-TR_1.0.2_x64-setup.exe`

---

## 📜 Lisans ve Açık Kaynak Teşekkürleri (Credits & Attributions)

Bu proje açık kaynaklı yazılımlardan ve topluluk projelerinden güç almaktadır:

- **[Zapret & WinWS2](https://github.com/bol-van/zapret)** — Geliştirici: [bol-van](https://github.com/bol-van) (MIT License)  
  *Windows ve Linux için bağımsız DPI engeli aşma çekirdeği.*
- **[WinDivert](https://github.com/basil00/Divert)** — Geliştirici: [basil00](https://github.com/basil00) & req-q (LGPLv3 / GPLv2)  
  *Windows kullanıcı alanı paket yakalama ve yönlendirme çekirdek sürücüsü.*
- **[dnscrypt-proxy](https://github.com/DNSCrypt/dnscrypt-proxy)** — Geliştirici: [Frank Denis](https://github.com/jedisct1) ve DNSCrypt Ekibi (ISC License)  
  *DNSCrypt v2 ve DoH (DNS over HTTPS) protokollerini destekleyen güvenli şifreli DNS istemcisi.*
- **[go-pcap2socks](https://github.com/zhxie/go-pcap2socks)** — Geliştirici: [zhxie](https://github.com/zhxie) (MIT License)  
  *Yerel ağdaki cihazların trafiğini SOCKS/DPI tüneline aktaran yönlendirici araç.*
- **[Tauri v2](https://github.com/tauri-apps/tauri)** — Tauri Programme (MIT / Apache-2.0)  
  *Rust tabanlı hafif ve güvenli masaüstü uygulama çerçevesi ve NSIS paketleyicisi.*

ZapretDPI-TR-Rust projesinin kendisi **[MIT Lisansı](LICENSE)** altında lisanslanmıştır.

---

## ⚠️ Sorumluluk Reddi (Disclaimer)

Bu araç, ağ analizi, dijital gizlilik ve sansüre karşı araştırma amacıyla geliştirilmiştir. Kullanıcılar, aracın kullanımından ve yerel mevzuatlara uygunluğundan kendileri sorumludur.
