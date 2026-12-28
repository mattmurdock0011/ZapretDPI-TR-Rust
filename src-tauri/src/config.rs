use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::Duration;

use tracing::{info, warn};

use crate::models::{AppConfig, CustomProfile, PresetEntry};

pub const DEFAULT_DUAL_STRATEGY: &str = r#"--filter-tcp=443 --filter-l7=tls --lua-init="fake_default_tls = tls_mod(fake_default_tls,'rnd')" --lua-desync="wssize:wsize=1:scale=6" --payload="tls_client_hello" --lua-desync="multisplit:blob=fake_default_tls:tcp_seq=-3000:pos=2:nodrop:repeats=1" --lua-desync="multisplit:pos=10:seqovl=#fake_default_tls:seqovl_pattern=fake_default_tls" --new --filter-udp=443,50000-65535 --filter-l7=quic,discord,stun --payload="quic_initial,discord_ip_discovery,stun" --lua-desync="fake:blob=0x0000000000000000:ip_ttl=5:ip6_ttl=5:repeats=2""#;

pub const DEFAULT_GLOBAL_STRATEGY: &str = r#"--filter-tcp=443 --filter-l7=tls --lua-init="fake_default_tls = tls_mod(fake_default_tls,'rnd')" --lua-desync="wssize:wsize=1:scale=6" --payload="tls_client_hello" --lua-desync="fake:blob=fake_default_tls:ip_ttl=5:ip6_ttl=5:tls_mod=rnd,dupsid,sni=google.com" --lua-desync="multisplit:pos=2:seqovl=#fake_default_tls:seqovl_pattern=fake_default_tls" --new --filter-tcp=80 --filter-l7=http --payload="http_req" --lua-desync="multisplit:pos=2" --new --filter-udp=443,51820,50000-65535 --filter-l7=quic,discord,stun,wireguard --payload="quic_initial,discord_ip_discovery,stun,wireguard_initiation,wireguard_cookie" --lua-desync="fake:blob=0x0000000000000000:ip_ttl=5:ip6_ttl=5:repeats=2""#;

pub const PRESET_TURK_TELEKOM: &str = "--payload=tls_client_hello --lua-desync=multidisorder:pos=2:seqovl=1";
pub const PRESET_SUPERONLINE: &str = "--payload=tls_client_hello --lua-desync=multidisorder:pos=2:seqovl=1";
pub const PRESET_VODAFONE: &str = "--payload=tls_client_hello --lua-desync=multisplit:blob=fake_default_tls:ip_ttl=5:ip6_ttl=5:pos=2:nodrop:repeats=1";
pub const PRESET_TELEKOM_MOBIL: &str = "--payload=tls_client_hello --lua-desync=fake:blob=0x00000000:ip_ttl=5:ip6_ttl=5:repeats=1";

// Verified ByeDPI v0.17.3 Turkish ISP equivalents used on macOS.
// Note: ByeDPI compiles FAKE_SUPPORT (-f/-n) only on Linux/Windows, never on Darwin (__APPLE__),
// and desync.c requires ascending byte positions within each group (pos >= lp).
pub const BYEDPI_GLOBAL_STRATEGY: &str = "-r 1+s -d 1 -o 2+s -a 1 -M h,d -A torst,ssl_err -q 1 -s 1+s";
pub const BYEDPI_DUAL_STRATEGY: &str = "-r 1+s -d 1 -a 1 -A torst,ssl_err -o 1+s -r 1+s";
pub const BYEDPI_TURK_TELEKOM: &str = "-r 1+s -d 1 -M h,d -A torst -s 2";
pub const BYEDPI_SUPERONLINE: &str = "-o 1 -r 1+s -A torst,ssl_err -q 1+s -a 1";
pub const BYEDPI_VODAFONE: &str = "-o 1 -s 2 -a 1 -A torst,ssl_err -r 1+s -d 1";
pub const BYEDPI_TELEKOM_MOBIL: &str = "-q 1 -r 1+s -a 1 -A torst,ssl_err -d 2 -o 1+s";

const DEFAULT_HOSTLIST: &[&str] = &[
    "discord.com",
    "discord.gg",
    "discordapp.com",
    "discordapp.net",
    "updates.discord.com",
    "dl.discordapp.net",
    "gateway.discord.gg",
    "cdn.discordapp.com",
    "media.discordapp.net",
    "roblox.com",
];

const DEFAULT_EXCLUDES: &[&str] = &["com.tr", "gov.tr", "google.com", "googleapis.com"];

const DNS_DOH_EXCLUDES: &[&str] = &[
    "8.8.8.8",
    "8.8.4.4",
    "dns.google",
    "1.1.1.1",
    "1.0.0.1",
    "cloudflare-dns.com",
    "9.9.9.9",
    "149.112.112.112",
    "dns.quad9.net",
    "94.140.14.14",
    "94.140.15.15",
    "dns.adguard-dns.com",
];

#[derive(Debug, Clone, Copy)]
pub enum ConfigFileKind {
    Json,
    CustomProfiles,
    Strategy2,
    Hostlist,
    AutoHostlist,
    ExcludeList,
}

#[derive(Debug, Clone)]
pub struct ConfigService {
    pub user_data_dir: PathBuf,
    pub config_dir: PathBuf,
    pub runtime_dir: PathBuf,
    pub runtime_bin_dir: PathBuf,
    pub logs_dir: PathBuf,
    pub source_bin_dir: Option<PathBuf>,
    pub hardened: bool,
}

impl ConfigService {
    pub fn resolve_data_dirs() -> (PathBuf, PathBuf) {
        #[cfg(target_os = "windows")]
        let user_data_dir = std::env::var_os("ProgramData")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"))
            .join("ZapretDPI-TR");

        #[cfg(target_os = "macos")]
        let user_data_dir = std::env::var_os("HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("/tmp"))
            .join("Library")
            .join("Application Support")
            .join("ZapretDPI-TR");

        #[cfg(target_os = "linux")]
        let user_data_dir = {
            if is_unix_root() {
                PathBuf::from("/var/lib/zapretdpi-tr")
            } else if let Some(xdg) = std::env::var_os("XDG_DATA_HOME").filter(|v| !v.is_empty()) {
                PathBuf::from(xdg).join("zapretdpi-tr")
            } else {
                std::env::var_os("HOME")
                    .map(PathBuf::from)
                    .unwrap_or_else(|| PathBuf::from("/tmp"))
                    .join(".local")
                    .join("share")
                    .join("zapretdpi-tr")
            }
        };

        let logs_dir = user_data_dir.join("logs");
        (user_data_dir, logs_dir)
    }

    /// Resolves and (on Windows) hardens the data directory BEFORE creating `logs_dir` or initializing logging.
    /// Automatically self-heals broken v1.0.9 empty-DACL installations on Windows.
    pub fn prepare_data_dirs() -> (PathBuf, PathBuf, Result<(), String>) {
        let (user_data_dir, logs_dir) = Self::resolve_data_dirs();
        #[cfg(windows)]
        let harden_res = harden_windows_data_dir(&user_data_dir, true);
        #[cfg(not(windows))]
        let harden_res: Result<(), String> = Ok(());

        if harden_res.is_ok() {
            let _ = fs::create_dir_all(&logs_dir);
        }
        (user_data_dir, logs_dir, harden_res)
    }

    pub fn new(resource_dir: Option<PathBuf>) -> Self {
        let (user_data_dir, logs_dir, harden_res) = Self::prepare_data_dirs();
        Self::new_with_dirs(user_data_dir, logs_dir, resource_dir, harden_res.is_ok())
    }

    pub fn new_with_dirs(
        user_data_dir: PathBuf,
        logs_dir: PathBuf,
        resource_dir: Option<PathBuf>,
        hardened: bool,
    ) -> Self {
        let config_dir = user_data_dir.join("config");
        let runtime_dir = user_data_dir.join("runtime");
        let runtime_bin_dir = runtime_dir.join("bin");

        let source_bin_dir = Self::resolve_source_bin_dir(resource_dir);
        info!("Resolved source_bin_dir: {:?}", source_bin_dir);

        let svc = Self {
            user_data_dir,
            config_dir,
            runtime_dir,
            runtime_bin_dir,
            logs_dir,
            source_bin_dir,
            hardened,
        };
        if hardened {
            svc.ensure_directories();
        }
        svc
    }

    fn resolve_source_bin_dir(resource_dir: Option<PathBuf>) -> Option<PathBuf> {
        let mut candidates = Vec::new();
        if let Some(res) = resource_dir {
            let clean = strip_verbatim_prefix(&res);
            candidates.push(clean.join("resources").join("bin"));
            candidates.push(clean.join("bin"));
        }
        if let Ok(exe) = std::env::current_exe() {
            let clean_exe = strip_verbatim_prefix(&exe);
            if let Some(dir) = clean_exe.parent() {
                candidates.push(dir.join("resources").join("bin"));
                candidates.push(dir.join("bin"));
                if let Some(parent) = dir.parent() {
                    // macOS .app/Contents/Resources/resources/bin
                    candidates.push(parent.join("Resources").join("resources").join("bin"));
                    candidates.push(parent.join("Resources").join("bin"));
                    candidates.push(parent.join("resources").join("bin"));
                    candidates.push(parent.join("bin"));
                }
            }
        }
        if let Ok(cwd) = std::env::current_dir() {
            let clean_cwd = strip_verbatim_prefix(&cwd);
            candidates.push(clean_cwd.join("src-tauri").join("resources").join("bin"));
            candidates.push(clean_cwd.join("resources").join("bin"));
            candidates.push(clean_cwd.join("bin"));
        }

        candidates.into_iter().find(|p| {
            p.join("zapret").is_dir()
                || p.join("byedpi").is_dir()
                || p.join("dnscrypt-proxy").is_dir()
        })
    }

    pub fn path(&self, kind: ConfigFileKind) -> PathBuf {
        match kind {
            ConfigFileKind::Json => self.config_dir.join("config.json"),
            ConfigFileKind::CustomProfiles => self.config_dir.join("custom_profiles.json"),
            ConfigFileKind::Strategy2 => self.config_dir.join("zapret2-profile.txt"),
            ConfigFileKind::Hostlist => self.config_dir.join("hostlist.txt"),
            ConfigFileKind::AutoHostlist => self.config_dir.join("autohostlist.txt"),
            ConfigFileKind::ExcludeList => self.config_dir.join("excludelist.txt"),
        }
    }

    pub fn zapret_winws_dir(&self) -> PathBuf {
        #[cfg(target_os = "windows")]
        {
            self.runtime_bin_dir.join("zapret").join("zapret-winws")
        }
        #[cfg(target_os = "linux")]
        {
            self.runtime_bin_dir.join("zapret")
        }
        #[cfg(target_os = "macos")]
        {
            self.runtime_bin_dir.join("byedpi")
        }
    }

    pub fn winws2_exe_path(&self) -> PathBuf {
        #[cfg(target_os = "windows")]
        {
            self.zapret_winws_dir().join("winws2.exe")
        }
        #[cfg(target_os = "linux")]
        {
            self.zapret_winws_dir().join("nfqws2")
        }
        #[cfg(target_os = "macos")]
        {
            self.zapret_winws_dir().join("ciadpi")
        }
    }

    pub fn lua_dir(&self) -> PathBuf {
        self.zapret_winws_dir().join("lua")
    }

    pub fn blockcheck_dir(&self) -> PathBuf {
        self.runtime_bin_dir.join("zapret").join("blockcheck")
    }

    pub fn blockcheck2_log(&self) -> PathBuf {
        self.blockcheck_dir().join("blockcheck2.log")
    }

    pub fn cygwin_bash_path(&self) -> PathBuf {
        #[cfg(target_os = "windows")]
        {
            self.runtime_bin_dir
                .join("zapret")
                .join("cygwin")
                .join("bin")
                .join("bash.exe")
        }
        #[cfg(not(target_os = "windows"))]
        {
            PathBuf::from("/bin/bash")
        }
    }

    pub fn dnscrypt_dir(&self) -> PathBuf {
        self.runtime_bin_dir.join("dnscrypt-proxy")
    }

    pub fn dnscrypt_exe_path(&self) -> PathBuf {
        #[cfg(target_os = "windows")]
        {
            self.dnscrypt_dir().join("dnscrypt-proxy.exe")
        }
        #[cfg(not(target_os = "windows"))]
        {
            self.dnscrypt_dir().join("dnscrypt-proxy")
        }
    }

    pub fn go_pcap2socks_dir(&self) -> PathBuf {
        self.runtime_bin_dir.join("go-pcap2socks")
    }

    pub fn go_pcap2socks_exe_path(&self) -> PathBuf {
        self.go_pcap2socks_dir().join("go-pcap2socks.exe")
    }

    pub fn crash_log_path(&self) -> PathBuf {
        self.user_data_dir.join("zapret_crash.log")
    }

    pub fn pid_file_path(&self) -> PathBuf {
        self.runtime_dir.join("nfqws2.pid")
    }

    pub fn ensure_directories(&self) {
        if !self.hardened {
            tracing::error!(
                "Refusing to populate unhardened/unsafe data directory {:?}",
                self.user_data_dir
            );
            return;
        }

        for dir in [
            &self.user_data_dir,
            &self.config_dir,
            &self.runtime_dir,
            &self.runtime_bin_dir,
            &self.logs_dir,
        ] {
            if let Err(e) = fs::create_dir_all(dir) {
                warn!("Could not create directory {:?}: {}", dir, e);
            }
        }

        self.ensure_runtime_binaries();

        // Seed config.json on fresh installs so settings are always persisted on disk.
        let cfg_path = self.path(ConfigFileKind::Json);
        if !cfg_path.exists() {
            let _ = self.save_config(&AppConfig::default());
        }

        let hostlist = self.path(ConfigFileKind::Hostlist);
        if !hostlist.exists() {
            let _ = fs::write(&hostlist, DEFAULT_HOSTLIST.join("\n") + "\n");
        }

        let autohost = self.path(ConfigFileKind::AutoHostlist);
        if !autohost.exists() {
            let _ = fs::write(&autohost, "");
        }

        let exclude = self.path(ConfigFileKind::ExcludeList);
        if !exclude.exists() {
            let _ = fs::write(&exclude, DEFAULT_EXCLUDES.join("\n") + "\n");
        }

        // Ensure DoH upstream endpoints stay excluded from DPI interception.
        if let Ok(existing_text) = fs::read_to_string(&exclude) {
            let mut existing: HashSet<String> = existing_text
                .lines()
                .map(|l| l.trim().to_ascii_lowercase())
                .filter(|l| !l.is_empty())
                .collect();
            let mut to_append = String::new();
            for dns in DNS_DOH_EXCLUDES {
                if existing.insert((*dns).to_string()) {
                    to_append.push_str(dns);
                    to_append.push('\n');
                }
            }
            if !to_append.is_empty() {
                let mut combined = existing_text;
                if !combined.is_empty() && !combined.ends_with('\n') {
                    combined.push('\n');
                }
                combined.push_str(&to_append);
                let _ = fs::write(&exclude, combined);
            }
        }

        let strat_path = self.path(ConfigFileKind::Strategy2);
        let needs_seed = match fs::read_to_string(&strat_path) {
            Ok(txt) => {
                txt.contains("--dpi-desync=")
                    || txt.trim().is_empty()
                    || (cfg!(target_os = "macos") && txt.contains("--lua-desync"))
            }
            Err(_) => true,
        };
        if needs_seed {
            #[cfg(target_os = "macos")]
            let _ = fs::write(&strat_path, BYEDPI_GLOBAL_STRATEGY);
            #[cfg(not(target_os = "macos"))]
            let _ = fs::write(&strat_path, DEFAULT_DUAL_STRATEGY);
        }
    }

    pub fn ensure_runtime_binaries(&self) {
        if !self.hardened {
            warn!("Skipping runtime binary sync: data directory is not hardened.");
            return;
        }
        let Some(ref src) = self.source_bin_dir else {
            warn!("source_bin_dir not found; runtime binaries cannot be synced.");
            return;
        };
        info!(
            "Syncing runtime binaries from {:?} to {:?}",
            src, self.runtime_bin_dir
        );
        let errors = copy_dir_recursive(src, &self.runtime_bin_dir);
        if errors > 0 {
            warn!(
                "Runtime binary sync completed with {} copy error(s) (possibly locked or blocked by AV).",
                errors
            );
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let bc = self.blockcheck_dir().join("zapret2");
            let mut execs = vec![
                self.winws2_exe_path(),
                self.dnscrypt_exe_path(),
                bc.join("blog.sh"),
                bc.join("blockcheck2.sh"),
                bc.join("nfq2").join("nfqws2"),
                bc.join("mdig").join("mdig"),
                bc.join("ip2net").join("ip2net"),
            ];
            if let Ok(entries) = fs::read_dir(&bc) {
                for e in entries.flatten() {
                    let p = e.path();
                    if p.extension().and_then(|s| s.to_str()) == Some("sh") {
                        execs.push(p);
                    }
                }
            }
            for bin in execs {
                if bin.exists() {
                    let _ = fs::set_permissions(&bin, fs::Permissions::from_mode(0o755));
                }
            }
        }
    }

    /// Verifies that all files required to launch the platform DPI engine exist in runtime_bin_dir.
    pub fn verify_winws_runtime(&self) -> Result<(), String> {
        if !self.hardened {
            return Err("UNSAFE_DATA_DIR: Data directory failed security hardening.".to_string());
        }
        let missing = self.list_missing_winws_files();
        if !missing.is_empty() {
            warn!(
                "Missing runtime files detected ({:?}); attempting re-sync...",
                missing
            );
            self.ensure_runtime_binaries();
            let still_missing = self.list_missing_winws_files();
            if !still_missing.is_empty() {
                return Err(format!("MISSING_RUNTIME_FILES:{}", still_missing.join(", ")));
            }
        }
        Ok(())
    }

    fn list_missing_winws_files(&self) -> Vec<&'static str> {
        #[cfg(target_os = "windows")]
        {
            let dir = self.zapret_winws_dir();
            let lua = self.lua_dir();
            let required: [(&'static str, PathBuf); 7] = [
                ("winws2.exe", dir.join("winws2.exe")),
                ("WinDivert.dll", dir.join("WinDivert.dll")),
                ("WinDivert64.sys", dir.join("WinDivert64.sys")),
                ("cygwin1.dll", dir.join("cygwin1.dll")),
                ("lua/zapret-lib.lua", lua.join("zapret-lib.lua")),
                ("lua/zapret-antidpi.lua", lua.join("zapret-antidpi.lua")),
                ("lua/zapret-auto.lua", lua.join("zapret-auto.lua")),
            ];
            required
                .into_iter()
                .filter_map(|(name, p)| (!p.exists()).then_some(name))
                .collect()
        }
        #[cfg(target_os = "linux")]
        {
            let dir = self.zapret_winws_dir();
            let lua = self.lua_dir();
            let required: [(&'static str, PathBuf); 4] = [
                ("nfqws2", dir.join("nfqws2")),
                ("lua/zapret-lib.lua", lua.join("zapret-lib.lua")),
                ("lua/zapret-antidpi.lua", lua.join("zapret-antidpi.lua")),
                ("lua/zapret-auto.lua", lua.join("zapret-auto.lua")),
            ];
            required
                .into_iter()
                .filter_map(|(name, p)| (!p.exists()).then_some(name))
                .collect()
        }
        #[cfg(target_os = "macos")]
        {
            let exe = self.winws2_exe_path();
            if exe.exists() {
                Vec::new()
            } else {
                vec!["ciadpi"]
            }
        }
    }

    pub fn load_config(&self) -> AppConfig {
        let path = self.path(ConfigFileKind::Json);
        if let Ok(text) = fs::read_to_string(&path) {
            match serde_json::from_str::<AppConfig>(&text) {
                Ok(mut cfg) => {
                    if cfg.language.trim().is_empty() {
                        cfg.language = "tr".to_string();
                    }
                    cfg.active_strategy =
                        Self::normalize_strategy_for_lang(&cfg.active_strategy, &cfg.language);
                    return cfg;
                }
                Err(e) => warn!("Failed to parse config.json: {}", e),
            }
        }
        AppConfig::default()
    }

    pub fn save_config(&self, config: &AppConfig) -> Result<(), String> {
        if !self.hardened {
            return Err("UNSAFE_DATA_DIR".to_string());
        }
        let json = serde_json::to_string_pretty(config).map_err(|e| e.to_string())?;
        fs::write(self.path(ConfigFileKind::Json), json).map_err(|e| e.to_string())
    }

    pub fn load_custom_profiles(&self) -> Vec<CustomProfile> {
        let path = self.path(ConfigFileKind::CustomProfiles);
        if let Ok(text) = fs::read_to_string(&path) {
            if let Ok(list) = serde_json::from_str::<Vec<CustomProfile>>(&text) {
                return list;
            }
        }
        Vec::new()
    }

    pub fn save_custom_profiles(&self, profiles: &[CustomProfile]) -> Result<(), String> {
        if !self.hardened {
            return Err("UNSAFE_DATA_DIR".to_string());
        }
        let json = serde_json::to_string_pretty(profiles).map_err(|e| e.to_string())?;
        fs::write(self.path(ConfigFileKind::CustomProfiles), json).map_err(|e| e.to_string())
    }

    pub fn read_strategy_file(&self) -> String {
        fs::read_to_string(self.path(ConfigFileKind::Strategy2))
            .map(|s| s.trim().to_string())
            .unwrap_or_default()
    }

    pub fn save_strategy_file(&self, content: &str) -> Result<(), String> {
        if !self.hardened {
            return Err("UNSAFE_DATA_DIR".to_string());
        }
        fs::write(self.path(ConfigFileKind::Strategy2), content.trim()).map_err(|e| e.to_string())
    }

    pub fn read_hostlist(&self) -> String {
        fs::read_to_string(self.path(ConfigFileKind::Hostlist)).unwrap_or_default()
    }

    pub fn save_hostlist(&self, content: &str) -> Result<(), String> {
        if !self.hardened {
            return Err("UNSAFE_DATA_DIR".to_string());
        }
        fs::write(self.path(ConfigFileKind::Hostlist), content.trim()).map_err(|e| e.to_string())
    }

    pub fn read_excludelist(&self) -> String {
        fs::read_to_string(self.path(ConfigFileKind::ExcludeList)).unwrap_or_default()
    }

    pub fn save_excludelist(&self, content: &str) -> Result<(), String> {
        if !self.hardened {
            return Err("UNSAFE_DATA_DIR".to_string());
        }
        fs::write(self.path(ConfigFileKind::ExcludeList), content.trim()).map_err(|e| e.to_string())
    }

    pub fn preset_custom_label(lang: &str) -> &'static str {
        match lang {
            "en" => "Analysis Result (Custom File)",
            "ru" => "Результат анализа (Пользовательский)",
            _ => "Analiz Sonucu (Özel Dosya)",
        }
    }

    pub fn builtin_preset_names(lang: &str) -> Vec<&'static str> {
        match lang {
            "en" => vec![
                "Turkey Global Profile (Triple - Discord + ProtonVPN + Web)",
                "Turkey Dual Profile (Discord + Web/Roblox)",
                "Turk Telekom",
                "Superonline",
                "Vodafone",
                "Telekom Mobile",
            ],
            "ru" => vec![
                "Турция глобальный профиль (Discord + ProtonVPN + Web)",
                "Турция двойной профиль (Discord + Web/Roblox)",
                "Turk Telekom",
                "Superonline",
                "Vodafone",
                "Telekom Мобильный",
            ],
            _ => vec![
                "Türkiye Global (Üçlü Profil - Discord + ProtonVPN + Web)",
                "Türkiye Çift Profil (Discord + Web/Roblox)",
                "Türk Telekom",
                "Superonline",
                "Vodafone",
                "Telekom Mobil",
            ],
        }
    }

    pub fn normalize_strategy_for_lang(preset_name: &str, lang: &str) -> String {
        let custom_label = Self::preset_custom_label(lang);
        if let Some(after_open) = preset_name.strip_prefix('[') {
            if let Some((_, rest)) = after_open.split_once("] ") {
                return format!("[{custom_label}] {rest}");
            }
        }

        let lower = preset_name.to_lowercase();
        let names = Self::builtin_preset_names(lang);

        if lower.contains("özel dosya")
            || lower.contains("custom file")
            || lower.contains("пользовательский")
            || lower.contains("zapret2-profile.txt")
        {
            return custom_label.to_string();
        }
        if lower.contains("global")
            || lower.contains("üçlü")
            || lower.contains("triple")
            || lower.contains("глобальный")
        {
            return names[0].to_string();
        }
        if lower.contains("dual")
            || lower.contains("çift")
            || lower.contains("двухпрофильный")
            || lower.contains("двойной")
        {
            return names[1].to_string();
        }
        if preset_name.starts_with("Turk Telekom") || preset_name.starts_with("Türk Telekom") {
            return names[2].to_string();
        }
        if preset_name.starts_with("Superonline") {
            return names[3].to_string();
        }
        if preset_name.starts_with("Vodafone") {
            return names[4].to_string();
        }
        if lower.contains("telekom mobil")
            || lower.contains("telekom mobile")
            || lower.contains("telekom мобильный")
        {
            return names[5].to_string();
        }

        preset_name.to_string()
    }

    pub fn get_available_presets(&self) -> Vec<PresetEntry> {
        let cfg = self.load_config();
        let lang = cfg.language.as_str();
        let custom_label = Self::preset_custom_label(lang);
        let deleted_norm: HashSet<String> = cfg
            .deleted_presets
            .iter()
            .map(|d| Self::normalize_strategy_for_lang(d, lang))
            .collect();
        let mut entries = Vec::new();

        let file_entry = custom_label.to_string();
        if !deleted_norm.contains(&file_entry) {
            entries.push(PresetEntry {
                id: file_entry,
                is_custom: false,
                is_file: true,
                strategy: self.read_strategy_file(),
            });
        }

        for profile in self.load_custom_profiles() {
            let id = format!("[{}] {}", custom_label, profile.name);
            if !deleted_norm.contains(&id) {
                entries.push(PresetEntry {
                    id,
                    is_custom: true,
                    is_file: false,
                    strategy: profile.parameters,
                });
            }
        }

        for name in Self::builtin_preset_names(lang) {
            let id = name.to_string();
            if !deleted_norm.contains(&id) {
                entries.push(PresetEntry {
                    strategy: self.get_preset_strategy_string(&id),
                    id,
                    is_custom: false,
                    is_file: false,
                });
            }
        }

        entries
    }

    pub fn get_preset_strategy_string(&self, preset_name: &str) -> String {
        #[cfg(target_os = "macos")]
        {
            return self.get_byedpi_strategy_for_preset(preset_name);
        }

        #[cfg(not(target_os = "macos"))]
        {
            if let Some(after_open) = preset_name.strip_prefix('[') {
                if let Some((_, rest)) = after_open.split_once("] ") {
                    if let Some(p) = self
                        .load_custom_profiles()
                        .into_iter()
                        .find(|p| p.name == rest)
                    {
                        return p.parameters;
                    }
                }
            }

            let cfg = self.load_config();
            let lower = preset_name.to_lowercase();

            if preset_name == Self::preset_custom_label(&cfg.language)
                || lower.contains("zapret2-profile.txt")
                || lower.contains("strategy2.txt")
                || lower.contains("strategy.txt")
                || lower.contains("özel dosya")
                || lower.contains("custom file")
                || lower.contains("пользовательский")
            {
                return self.read_strategy_file();
            }
            if lower.contains("manuel giriş") || lower.contains("manual input") {
                return cfg.custom_strategy;
            }
            if lower.contains("global")
                || lower.contains("üçlü")
                || lower.contains("triple")
                || lower.contains("глобальный")
            {
                return DEFAULT_GLOBAL_STRATEGY.to_string();
            }
            if lower.contains("dual")
                || lower.contains("çift")
                || lower.contains("двухпрофильный")
                || lower.contains("двойной")
            {
                return DEFAULT_DUAL_STRATEGY.to_string();
            }
            if preset_name.starts_with("Turk Telekom") || preset_name.starts_with("Türk Telekom") {
                return PRESET_TURK_TELEKOM.to_string();
            }
            if preset_name.starts_with("Superonline") {
                return PRESET_SUPERONLINE.to_string();
            }
            if preset_name.starts_with("Vodafone") {
                return PRESET_VODAFONE.to_string();
            }
            if lower.contains("telekom mobil")
                || lower.contains("telekom mobile")
                || lower.contains("telekom мобильный")
            {
                return PRESET_TELEKOM_MOBIL.to_string();
            }

            self.read_strategy_file()
        }
    }

    #[allow(dead_code)]
    pub fn get_byedpi_strategy_for_preset(&self, preset_name: &str) -> String {
        if let Some(after_open) = preset_name.strip_prefix('[') {
            if let Some((_, rest)) = after_open.split_once("] ") {
                if let Some(p) = self
                    .load_custom_profiles()
                    .into_iter()
                    .find(|p| p.name == rest)
                {
                    if !p.parameters.contains("--lua-desync") && !p.parameters.trim().is_empty() {
                        return p.parameters;
                    }
                }
            }
        }

        let lower = preset_name.to_lowercase();
        if lower.contains("global")
            || lower.contains("üçlü")
            || lower.contains("triple")
            || lower.contains("глобальный")
        {
            return BYEDPI_GLOBAL_STRATEGY.to_string();
        }
        if lower.contains("dual")
            || lower.contains("çift")
            || lower.contains("двухпрофильный")
            || lower.contains("двойной")
        {
            return BYEDPI_DUAL_STRATEGY.to_string();
        }
        if preset_name.starts_with("Turk Telekom") || preset_name.starts_with("Türk Telekom") {
            return BYEDPI_TURK_TELEKOM.to_string();
        }
        if preset_name.starts_with("Superonline") {
            return BYEDPI_SUPERONLINE.to_string();
        }
        if preset_name.starts_with("Vodafone") {
            return BYEDPI_VODAFONE.to_string();
        }
        if lower.contains("telekom mobil")
            || lower.contains("telekom mobile")
            || lower.contains("telekom мобильный")
        {
            return BYEDPI_TELEKOM_MOBIL.to_string();
        }

        let raw = self.read_strategy_file();
        if !raw.is_empty() && !raw.contains("--lua-desync") {
            return raw;
        }
        BYEDPI_GLOBAL_STRATEGY.to_string()
    }
}

#[cfg(target_os = "linux")]
pub fn is_unix_root() -> bool {
    std::process::Command::new("id")
        .arg("-u")
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| s.trim() == "0")
        .unwrap_or(false)
}

fn strip_verbatim_prefix(path: &Path) -> PathBuf {
    let s = path.to_string_lossy();
    if let Some(stripped) = s.strip_prefix(r"\\?\UNC\") {
        PathBuf::from(format!(r"\\{stripped}"))
    } else if let Some(stripped) = s.strip_prefix(r"\\?\") {
        PathBuf::from(stripped)
    } else {
        path.to_path_buf()
    }
}

fn copy_dir_recursive(src: &Path, dst: &Path) -> usize {
    let mut errors = 0usize;
    if let Err(e) = fs::create_dir_all(dst) {
        warn!("Failed to create dir {:?}: {}", dst, e);
        return 1;
    }
    let Ok(entries) = fs::read_dir(src) else {
        warn!("Failed to read source dir {:?}", src);
        return 1;
    };

    for entry in entries.flatten() {
        let path = entry.path();
        let fname = entry.file_name();
        // Never overwrite user's generated dnscrypt-proxy.toml with the bundled default template.
        if fname.eq_ignore_ascii_case("dnscrypt-proxy.toml") {
            continue;
        }
        let target = dst.join(&fname);
        if path.is_dir() {
            errors += copy_dir_recursive(&path, &target);
        } else {
            let should_copy = match (fs::metadata(&path), fs::metadata(&target)) {
                (Ok(sm), Ok(tm)) => {
                    if sm.len() != tm.len() {
                        true
                    } else {
                        match (sm.modified(), tm.modified()) {
                            (Ok(st), Ok(tt)) => st > tt,
                            _ => false,
                        }
                    }
                }
                (Ok(_), Err(_)) => true,
                _ => false,
            };
            if should_copy {
                if let Err(first_err) = fs::copy(&path, &target) {
                    thread::sleep(Duration::from_millis(150));
                    if let Err(second_err) = fs::copy(&path, &target) {
                        warn!(
                            "Failed to copy {:?} -> {:?} ({} / {})",
                            path, target, first_err, second_err
                        );
                        errors += 1;
                    }
                }
                #[cfg(unix)]
                if let Ok(meta) = fs::metadata(&path) {
                    let _ = fs::set_permissions(&target, meta.permissions());
                }
                #[cfg(target_os = "macos")]
                {
                    // Strip inherited Gatekeeper quarantine xattr so bundled helper binaries can spawn.
                    let _ = std::process::Command::new("xattr")
                        .args(["-d", "com.apple.quarantine"])
                        .arg(&target)
                        .stdout(std::process::Stdio::null())
                        .stderr(std::process::Stdio::null())
                        .status();
                }
            }
        }
    }
    errors
}

/// Hardens Windows data/update directories against local unprivileged tampering:
/// 1) Rejects symlinks/reparse points on `dir` AND every existing descendant (fail-closed).
/// 2) Reassigns ownership to `BUILTIN\Administrators` (`takeown /F <path> /A`, locale-independent — no `/D`)
///    so a pre-creating standard user cannot use NTFS Owner `WRITE_DAC` to undo the DACL.
/// 3) Locks `dir` alone with separate `/grant:r` switches (NEVER `/T` with `(OI)(CI)`, which creates
///    0-ACE empty DACLs on regular files!) and resets descendants with `/reset /T /C /L /Q` so they
///    cleanly inherit `(I)(F)` / `(I)(OI)(CI)(F)` — also self-healing broken v1.0.9 installations.
#[cfg(windows)]
pub fn harden_windows_data_dir(dir: &Path, allow_users_read: bool) -> Result<(), String> {
    use std::io::ErrorKind;
    use std::os::windows::fs::MetadataExt;
    use std::os::windows::process::CommandExt;

    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
    const CREATE_NO_WINDOW: u32 = 0x08000000;

    let sys32 = std::env::var_os("SystemRoot")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"))
        .join("System32");
    let takeown_exe = sys32.join("takeown.exe");
    let icacls_exe = sys32.join("icacls.exe");

    let run_takeown_single = |target: &Path| -> Result<(), String> {
        let st = std::process::Command::new(&takeown_exe)
            .args(["/F"])
            .arg(target)
            .arg("/A")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .creation_flags(CREATE_NO_WINDOW)
            .status()
            .map_err(|e| format!("Failed to execute takeown.exe for {}: {e}", target.display()))?;
        if !st.success() {
            return Err(format!(
                "takeown.exe failed on {} (exit {:?})",
                target.display(),
                st.code()
            ));
        }
        Ok(())
    };

    let verify_real_entry = |p: &Path, must_be_dir: bool| -> Result<bool, String> {
        match fs::symlink_metadata(p) {
            Ok(meta) => {
                if meta.file_type().is_symlink()
                    || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
                {
                    return Err(format!(
                        "Refusing symlink/reparse-point path: {}",
                        p.display()
                    ));
                }
                if must_be_dir && !meta.is_dir() {
                    return Err(format!("Expected directory, found non-directory: {}", p.display()));
                }
                Ok(true)
            }
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
            Err(e) => Err(format!(
                "Cannot inspect metadata for {}: {e}",
                p.display()
            )),
        }
    };

    let existed = verify_real_entry(dir, true)?;
    if !existed {
        fs::create_dir_all(dir).map_err(|e| format!("Failed to create {}: {e}", dir.display()))?;
    }
    if !verify_real_entry(dir, true)? {
        return Err(format!("Directory disappeared after creation: {}", dir.display()));
    }

    // Step 1: Take ownership of the verified root directory alone (defeats Owner WRITE_DAC & heals v1.0.9 lockout).
    run_takeown_single(dir)?;

    // Step 2: Apply directory DACL to `dir` alone (NO `/T`, separate `/grant:r` per SID, `/L` never follows links).
    // Locale-independent SIDs: S-1-5-18 = SYSTEM, S-1-5-32-544 = Administrators, S-1-5-32-545 = Users.
    let mut root_cmd = std::process::Command::new(&icacls_exe);
    root_cmd
        .arg(dir)
        .args([
            "/inheritance:r",
            "/grant:r",
            "*S-1-5-18:(OI)(CI)F",
            "/grant:r",
            "*S-1-5-32-544:(OI)(CI)F",
        ]);
    if allow_users_read {
        root_cmd.args(["/grant:r", "*S-1-5-32-545:(OI)(CI)RX"]);
    }
    let root_st = root_cmd
        .args(["/L", "/Q"])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .status()
        .map_err(|e| format!("Failed to execute icacls.exe on {}: {e}", dir.display()))?;
    if !root_st.success() {
        return Err(format!(
            "icacls.exe root ACL hardening failed on {} (exit {:?})",
            dir.display(),
            root_st.code()
        ));
    }

    // Re-verify root directory after ACL lock.
    verify_real_entry(dir, true)?;

    // Step 3: Walk every descendant top-down, locking each subdirectory BEFORE reading its entries so an
    // unprivileged pre-creator with SE_DACL_PROTECTED cannot plant a junction during the walk (TOCTOU defense).
    let mut stack = vec![dir.to_path_buf()];
    let mut descendants = Vec::new();
    while let Some(cur) = stack.pop() {
        if cur != dir {
            // Parent is already locked to SYSTEM + Administrators, so `cur` cannot be swapped under us.
            verify_real_entry(&cur, true)?;
            let own_ok = std::process::Command::new(&icacls_exe)
                .arg(&cur)
                .args(["/setowner", "*S-1-5-32-544", "/L", "/Q"])
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .creation_flags(CREATE_NO_WINDOW)
                .status()
                .map(|s| s.success())
                .unwrap_or(false);
            if !own_ok {
                verify_real_entry(&cur, true)?;
                run_takeown_single(&cur)?;
            }
            let rst_st = std::process::Command::new(&icacls_exe)
                .arg(&cur)
                .args(["/reset", "/L", "/Q"])
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .creation_flags(CREATE_NO_WINDOW)
                .status()
                .map_err(|e| format!("Failed to reset subdir ACL {}: {e}", cur.display()))?;
            if !rst_st.success() {
                verify_real_entry(&cur, true)?;
                run_takeown_single(&cur)?;
                let rst2 = std::process::Command::new(&icacls_exe)
                    .arg(&cur)
                    .args(["/reset", "/L", "/Q"])
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .creation_flags(CREATE_NO_WINDOW)
                    .status()
                    .map_err(|e| format!("Failed to reset subdir ACL {} on retry: {e}", cur.display()))?;
                if !rst2.success() {
                    return Err(format!("icacls /reset failed on subdir {}", cur.display()));
                }
            }
        }

        let entries = fs::read_dir(&cur)
            .map_err(|e| format!("Failed to read directory {}: {e}", cur.display()))?;

        for entry_res in entries {
            let entry = entry_res.map_err(|e| format!("Directory entry error in {}: {e}", cur.display()))?;
            let p = entry.path();
            let meta = fs::symlink_metadata(&p)
                .map_err(|e| format!("Cannot inspect {}: {e}", p.display()))?;
            if meta.file_type().is_symlink()
                || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
            {
                return Err(format!(
                    "Refusing symlink/reparse-point inside data directory: {}",
                    p.display()
                ));
            }
            descendants.push(p.clone());
            if meta.is_dir() {
                stack.push(p);
            }
        }
    }

    // Step 4: Normalize ownership + inherited ACLs across all verified descendants via `/reset /T /L /Q`
    // (deliberately WITHOUT `/C` so any access-denied file yields a non-zero exit code and triggers takeown recovery).
    if !descendants.is_empty() {
        let wildcard = dir.join("*");
        let owner_ok = std::process::Command::new(&icacls_exe)
            .arg(&wildcard)
            .args(["/setowner", "*S-1-5-32-544", "/T", "/L", "/Q"])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .creation_flags(CREATE_NO_WINDOW)
            .status()
            .map(|s| s.success())
            .unwrap_or(false);

        let reset_ok = if owner_ok {
            std::process::Command::new(&icacls_exe)
                .arg(&wildcard)
                .args(["/reset", "/T", "/L", "/Q"])
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .creation_flags(CREATE_NO_WINDOW)
                .status()
                .map(|s| s.success())
                .unwrap_or(false)
        } else {
            false
        };

        if !reset_ok {
            // Self-heal broken v1.0.9 empty-DACL files or attacker-denied entries individually (verified reparse-free).
            for item in &descendants {
                verify_real_entry(item, false)?;
                run_takeown_single(item)?;
            }
            let retry_st = std::process::Command::new(&icacls_exe)
                .arg(&wildcard)
                .args(["/reset", "/T", "/L", "/Q"])
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .creation_flags(CREATE_NO_WINDOW)
                .status()
                .map_err(|e| format!("Failed to reset descendant ACLs under {}: {e}", dir.display()))?;
            if !retry_st.success() {
                return Err(format!(
                    "icacls.exe /reset failed under {} after ownership recovery (exit {:?})",
                    dir.display(),
                    retry_st.code()
                ));
            }
        }
    }

    // Step 5: Final post-lock reparse-point verification pass across the entire locked tree (fail-closed).
    let mut verify_stack = vec![dir.to_path_buf()];
    while let Some(cur) = verify_stack.pop() {
        verify_real_entry(&cur, true)?;
        let entries = fs::read_dir(&cur)
            .map_err(|e| format!("Post-lock verify failed on {}: {e}", cur.display()))?;
        for entry_res in entries {
            let entry = entry_res.map_err(|e| format!("Post-lock entry error in {}: {e}", cur.display()))?;
            let p = entry.path();
            let meta = fs::symlink_metadata(&p)
                .map_err(|e| format!("Post-lock metadata error on {}: {e}", p.display()))?;
            if meta.file_type().is_symlink()
                || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
            {
                return Err(format!(
                    "Post-lock detected symlink/reparse-point inside data directory: {}",
                    p.display()
                ));
            }
            if meta.is_dir() {
                verify_stack.push(p);
            }
        }
    }

    // Keep `updates/` strictly SYSTEM + Administrators (no Users read) if it exists under user_data_dir.
    if allow_users_read {
        let updates_dir = dir.join("updates");
        if verify_real_entry(&updates_dir, true)? {
            harden_windows_data_dir(&updates_dir, false)?;
        }
    }

    Ok(())
}

#[cfg(all(test, windows))]
mod windows_acl_tests {
    use super::*;
    use std::io::Write;
    use std::os::windows::process::CommandExt;

    #[test]
    fn harden_windows_data_dir_heals_v109_empty_dacl_and_rejects_junctions() {
        const CREATE_NO_WINDOW: u32 = 0x08000000;
        let base = std::env::temp_dir().join(format!(
            "zapret_acl_ut_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        let logs = base.join("logs");
        let updates = base.join("updates");
        fs::create_dir_all(&logs).unwrap();
        fs::create_dir_all(&updates).unwrap();
        let log_file = logs.join("zapret-tr.log.2026-12-27");
        fs::write(&log_file, "initial\n").unwrap();

        // Simulate v1.0.9 regression: empty 0-ACE DACL on an existing file inside logs/
        let sys32 = std::env::var_os("SystemRoot")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\Windows"))
            .join("System32");
        let _ = std::process::Command::new(sys32.join("icacls.exe"))
            .arg(&log_file)
            .args(["/inheritance:r", "/grant:r", "*S-1-5-18:(OI)(CI)F", "/L", "/Q"])
            .creation_flags(CREATE_NO_WINDOW)
            .status();

        // harden_windows_data_dir MUST recover the empty-DACL file so elevated process can append to it
        harden_windows_data_dir(&base, true).expect("harden_windows_data_dir should succeed and self-heal");
        let mut f = fs::OpenOptions::new()
            .append(true)
            .open(&log_file)
            .expect("log file must remain writable/appendable after hardening");
        writeln!(f, "appended-after-harden").unwrap();
        drop(f);

        // Must reject any directory containing a planted NTFS junction
        let target = std::env::temp_dir().join(format!("zapret_acl_ut_tgt_{}", std::process::id()));
        let _ = fs::remove_dir_all(&target);
        fs::create_dir_all(&target).unwrap();
        let junction = base.join("evil_link");
        let mk = std::process::Command::new("cmd.exe")
            .args(["/C", "mklink", "/J"])
            .arg(&junction)
            .arg(&target)
            .creation_flags(CREATE_NO_WINDOW)
            .status()
            .unwrap();
        assert!(mk.success(), "mklink /J failed");
        assert!(
            harden_windows_data_dir(&base, true).is_err(),
            "harden_windows_data_dir must refuse trees containing junctions"
        );

        let _ = fs::remove_dir(&junction);
        let _ = fs::remove_dir_all(&target);
        let _ = fs::remove_dir_all(&base);
    }
}
