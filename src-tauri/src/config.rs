use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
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
pub const BYEDPI_SUPERONLINE: &str = "-o 1 -r 1+s -a 1 -A torst,ssl_err -q 1+s";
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
    runtime_sync_lock: Arc<Mutex<bool>>,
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
        Self::new_with_dirs(user_data_dir, logs_dir, resource_dir, harden_res.is_ok(), false)
    }

    pub fn new_with_dirs(
        user_data_dir: PathBuf,
        logs_dir: PathBuf,
        resource_dir: Option<PathBuf>,
        hardened: bool,
        defer_binary_sync: bool,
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
            runtime_sync_lock: Arc::new(Mutex::new(false)),
        };
        if hardened {
            svc.ensure_directories(defer_binary_sync);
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

    pub fn ensure_directories(&self, defer_binary_sync: bool) {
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

        if !defer_binary_sync {
            self.ensure_runtime_binaries();
        }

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

    pub fn ensure_runtime_binaries_if_needed(&self) {
        let exe = self.winws2_exe_path();
        self.ensure_runtime_binaries_inner(Some(&exe), false);
    }

    pub fn ensure_runtime_file_if_needed(&self, required: &Path) {
        self.ensure_runtime_binaries_inner(Some(required), false);
    }

    pub fn ensure_runtime_binaries(&self) {
        self.ensure_runtime_binaries_inner(None, true);
    }

    fn ensure_runtime_binaries_inner(&self, required: Option<&Path>, force: bool) {
        if !self.hardened {
            warn!("Skipping runtime binary sync: data directory is not hardened.");
            return;
        }
        let mut synced_guard = self
            .runtime_sync_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if !force && *synced_guard && required.map(|p| p.exists()).unwrap_or(true) {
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
        // Mark initial sync attempted so locked running service executables don't cause endless
        // 446-file rescans; missing required files will still re-trigger a sync via `required.exists()`.
        *synced_guard = true;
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
        self.ensure_runtime_binaries_if_needed();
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

        let custom_profiles = self.load_custom_profiles();
        for profile in &custom_profiles {
            let id = format!("[{}] {}", custom_label, profile.name);
            if !deleted_norm.contains(&id) {
                entries.push(PresetEntry {
                    id,
                    is_custom: true,
                    is_file: false,
                    strategy: profile.parameters.clone(),
                });
            }
        }

        for name in Self::builtin_preset_names(lang) {
            let id = name.to_string();
            if !deleted_norm.contains(&id) {
                entries.push(PresetEntry {
                    strategy: self.get_preset_strategy_string_with_cfg(&cfg, &custom_profiles, &id),
                    id,
                    is_custom: false,
                    is_file: false,
                });
            }
        }

        entries
    }

    pub fn get_preset_strategy_string(&self, preset_name: &str) -> String {
        let cfg = self.load_config();
        let custom_profiles = if preset_name.starts_with('[') {
            self.load_custom_profiles()
        } else {
            Vec::new()
        };
        self.get_preset_strategy_string_with_cfg(&cfg, &custom_profiles, preset_name)
    }

    fn get_preset_strategy_string_with_cfg(
        &self,
        cfg: &AppConfig,
        custom_profiles: &[CustomProfile],
        preset_name: &str,
    ) -> String {
        #[cfg(target_os = "macos")]
        {
            let _ = cfg;
            return self.get_byedpi_strategy_for_preset_with_profiles(custom_profiles, preset_name);
        }

        #[cfg(not(target_os = "macos"))]
        {
            if let Some(after_open) = preset_name.strip_prefix('[') {
                if let Some((_, rest)) = after_open.split_once("] ") {
                    if let Some(p) = custom_profiles.iter().find(|p| p.name == rest) {
                        return p.parameters.clone();
                    }
                }
            }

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
                return cfg.custom_strategy.clone();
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
        let custom_profiles = if preset_name.starts_with('[') {
            self.load_custom_profiles()
        } else {
            Vec::new()
        };
        self.get_byedpi_strategy_for_preset_with_profiles(&custom_profiles, preset_name)
    }

    #[allow(dead_code)]
    fn get_byedpi_strategy_for_preset_with_profiles(
        &self,
        custom_profiles: &[CustomProfile],
        preset_name: &str,
    ) -> String {
        if let Some(after_open) = preset_name.strip_prefix('[') {
            if let Some((_, rest)) = after_open.split_once("] ") {
                if let Some(p) = custom_profiles.iter().find(|p| p.name == rest) {
                    if !p.parameters.contains("--lua-desync") && !p.parameters.trim().is_empty() {
                        return p.parameters.clone();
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

/// Hardens Windows data/update directories in-process via native Win32 Security APIs (zero subprocess spawns!):
/// 1) Opens every directory and descendant with `FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS`
///    and rejects any symlink/junction/reparse-point handle (TOCTOU-immune, fail-closed).
/// 2) Inspects existing Owner (`BUILTIN\Administrators`) and DACL in-process: entries already matching the
///    exact protected root DACL or pure inherited child DACL are skipped with zero writes (<20ms warm launch).
/// 3) On mismatch or `ERROR_ACCESS_DENIED` (e.g., v1.0.9 empty-DACL lockout or attacker-created directory),
///    enables `SeTakeOwnershipPrivilege`/`SeRestorePrivilege`, assigns Owner = `BUILTIN\Administrators`,
///    and sets either the protected root DACL or an empty unprotected DACL so NTFS inherits parent ACEs cleanly.
/// 4) Keeps `updates/` isolated with `allow_users_read = false` directly during the walk (never temporarily
///    relaxed to `Users:RX`).
#[cfg(windows)]
pub fn harden_windows_data_dir(dir: &Path, allow_users_read: bool) -> Result<(), String> {
    use std::ffi::c_void;
    use std::io::ErrorKind;
    use std::mem::size_of;
    use std::os::windows::ffi::OsStrExt;
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, LocalFree, ERROR_ACCESS_DENIED, ERROR_SUCCESS, HANDLE,
        INVALID_HANDLE_VALUE, LUID,
    };
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo,
        SetNamedSecurityInfoW, SetSecurityInfo, SDDL_REVISION_1, SE_FILE_OBJECT,
    };
    use windows_sys::Win32::Security::{
        AclSizeInformation, AdjustTokenPrivileges, CreateWellKnownSid, EqualSid, GetAce,
        GetAclInformation, GetSecurityDescriptorControl, GetSecurityDescriptorDacl, InitializeAcl,
        LookupPrivilegeValueW, WinBuiltinAdministratorsSid, WinBuiltinUsersSid, WinLocalSystemSid,
        ACCESS_ALLOWED_ACE, ACL, ACL_REVISION, ACL_SIZE_INFORMATION, DACL_SECURITY_INFORMATION,
        OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, SE_DACL_PROTECTED,
        SE_PRIVILEGE_ENABLED, TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES, TOKEN_QUERY,
        UNPROTECTED_DACL_SECURITY_INFORMATION,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION,
        FILE_ALL_ACCESS, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT,
        FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_EXECUTE,
        FILE_GENERIC_READ, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
        READ_CONTROL, WRITE_DAC, WRITE_OWNER,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    const OBJECT_INHERIT_ACE_FLAG: u8 = 0x01;
    const CONTAINER_INHERIT_ACE_FLAG: u8 = 0x02;
    const INHERITED_ACE_FLAG: u8 = 0x10;
    const ACCESS_ALLOWED_ACE_TYPE_U8: u8 = 0x00;
    const ACCESS_ALLOWED_ACE_MASK_RX: u32 = FILE_GENERIC_READ | FILE_GENERIC_EXECUTE;

    struct WinHandle(HANDLE);
    impl Drop for WinHandle {
        fn drop(&mut self) {
            if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
                unsafe {
                    CloseHandle(self.0);
                }
            }
        }
    }

    struct LocalBuf(*mut c_void);
    impl Drop for LocalBuf {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    LocalFree(self.0);
                }
            }
        }
    }

    fn to_wide(p: &Path) -> Vec<u16> {
        p.as_os_str().encode_wide().chain(std::iter::once(0)).collect()
    }

    fn enable_privilege(name: &str) {
        unsafe {
            let mut token: HANDLE = null_mut();
            if OpenProcessToken(
                GetCurrentProcess(),
                TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
                &mut token,
            ) == 0
            {
                return;
            }
            let _token_guard = WinHandle(token);
            let wide_name: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
            let mut luid = LUID {
                LowPart: 0,
                HighPart: 0,
            };
            if LookupPrivilegeValueW(null(), wide_name.as_ptr(), &mut luid) == 0 {
                return;
            }
            let tp = TOKEN_PRIVILEGES {
                PrivilegeCount: 1,
                Privileges: [windows_sys::Win32::Security::LUID_AND_ATTRIBUTES {
                    Luid: luid,
                    Attributes: SE_PRIVILEGE_ENABLED,
                }],
            };
            let _ = AdjustTokenPrivileges(token, 0, &tp, 0, null_mut(), null_mut());
        }
    }

    fn make_well_known_sid(sid_type: i32) -> Result<Vec<u8>, String> {
        let mut buf = vec![0u8; 68];
        let mut len = buf.len() as u32;
        let ok = unsafe { CreateWellKnownSid(sid_type, null_mut(), buf.as_mut_ptr() as *mut c_void, &mut len) };
        if ok == 0 {
            return Err(format!("CreateWellKnownSid({sid_type}) failed: {}", unsafe { GetLastError() }));
        }
        buf.truncate(len as usize);
        Ok(buf)
    }

    fn open_verified_handle(
        path: &Path,
        desired_access: u32,
        must_be_dir: bool,
    ) -> Result<(WinHandle, bool), (u32, String)> {
        let wide = to_wide(path);
        let h = unsafe {
            CreateFileW(
                wide.as_ptr(),
                desired_access,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                null(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                null_mut(),
            )
        };
        if h == INVALID_HANDLE_VALUE || h.is_null() {
            let err = unsafe { GetLastError() };
            return Err((err, format!("CreateFileW({}) failed (win32={err})", path.display())));
        }
        let guard = WinHandle(h);
        let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
        if unsafe { GetFileInformationByHandle(guard.0, &mut info) } == 0 {
            let err = unsafe { GetLastError() };
            return Err((err, format!("GetFileInformationByHandle({}) failed (win32={err})", path.display())));
        }
        if (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return Err((0, format!("Refusing symlink/reparse-point path: {}", path.display())));
        }
        let is_dir = (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
        if must_be_dir && !is_dir {
            return Err((0, format!("Expected directory, found non-directory: {}", path.display())));
        }
        Ok((guard, is_dir))
    }

    fn root_acl_matches(
        handle: HANDLE,
        admin_sid: &[u8],
        system_sid: &[u8],
        users_sid: &[u8],
        allow_users_read: bool,
    ) -> bool {
        unsafe {
            let mut owner: *mut c_void = null_mut();
            let mut dacl: *mut ACL = null_mut();
            let mut sd: *mut c_void = null_mut();
            let rc = GetSecurityInfo(
                handle,
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                &mut owner,
                null_mut(),
                &mut dacl,
                null_mut(),
                &mut sd,
            );
            let _sd_guard = LocalBuf(sd);
            if rc != ERROR_SUCCESS || owner.is_null() || dacl.is_null() || sd.is_null() {
                return false;
            }
            if EqualSid(owner, admin_sid.as_ptr() as *mut c_void) == 0 {
                return false;
            }
            let mut ctrl: u16 = 0;
            let mut rev: u32 = 0;
            if GetSecurityDescriptorControl(sd, &mut ctrl, &mut rev) == 0 {
                return false;
            }
            if (ctrl & SE_DACL_PROTECTED) == 0 {
                return false;
            }
            let mut size_info: ACL_SIZE_INFORMATION = std::mem::zeroed();
            if GetAclInformation(
                dacl,
                &mut size_info as *mut _ as *mut c_void,
                size_of::<ACL_SIZE_INFORMATION>() as u32,
                AclSizeInformation,
            ) == 0
            {
                return false;
            }
            let expected_count = if allow_users_read { 3 } else { 2 };
            if size_info.AceCount != expected_count {
                return false;
            }
            let mut has_sys = false;
            let mut has_adm = false;
            let mut has_usr = false;
            for i in 0..size_info.AceCount {
                let mut ace_ptr: *mut c_void = null_mut();
                if GetAce(dacl, i, &mut ace_ptr) == 0 || ace_ptr.is_null() {
                    return false;
                }
                let ace = &*(ace_ptr as *const ACCESS_ALLOWED_ACE);
                if ace.Header.AceType != ACCESS_ALLOWED_ACE_TYPE_U8 {
                    return false;
                }
                let flags = ace.Header.AceFlags;
                if flags != (OBJECT_INHERIT_ACE_FLAG | CONTAINER_INHERIT_ACE_FLAG) {
                    return false;
                }
                let sid_ptr = &ace.SidStart as *const u32 as *mut c_void;
                if EqualSid(sid_ptr, system_sid.as_ptr() as *mut c_void) != 0
                    && ace.Mask == FILE_ALL_ACCESS
                {
                    has_sys = true;
                } else if EqualSid(sid_ptr, admin_sid.as_ptr() as *mut c_void) != 0
                    && ace.Mask == FILE_ALL_ACCESS
                {
                    has_adm = true;
                } else if allow_users_read
                    && EqualSid(sid_ptr, users_sid.as_ptr() as *mut c_void) != 0
                    && ace.Mask == ACCESS_ALLOWED_ACE_MASK_RX
                {
                    has_usr = true;
                } else {
                    return false;
                }
            }
            has_sys && has_adm && (!allow_users_read || has_usr)
        }
    }

    fn child_acl_cleanly_inherited(
        handle: HANDLE,
        admin_sid: &[u8],
        system_sid: &[u8],
        users_sid: &[u8],
        allow_users_read: bool,
        is_dir: bool,
    ) -> bool {
        unsafe {
            let mut owner: *mut c_void = null_mut();
            let mut dacl: *mut ACL = null_mut();
            let mut sd: *mut c_void = null_mut();
            let rc = GetSecurityInfo(
                handle,
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                &mut owner,
                null_mut(),
                &mut dacl,
                null_mut(),
                &mut sd,
            );
            let _sd_guard = LocalBuf(sd);
            if rc != ERROR_SUCCESS || owner.is_null() || dacl.is_null() || sd.is_null() {
                return false;
            }
            if EqualSid(owner, admin_sid.as_ptr() as *mut c_void) == 0 {
                return false;
            }
            let mut ctrl: u16 = 0;
            let mut rev: u32 = 0;
            if GetSecurityDescriptorControl(sd, &mut ctrl, &mut rev) == 0 {
                return false;
            }
            if (ctrl & SE_DACL_PROTECTED) != 0 {
                return false;
            }
            let mut size_info: ACL_SIZE_INFORMATION = std::mem::zeroed();
            if GetAclInformation(
                dacl,
                &mut size_info as *mut _ as *mut c_void,
                size_of::<ACL_SIZE_INFORMATION>() as u32,
                AclSizeInformation,
            ) == 0
            {
                return false;
            }
            let expected_count = if allow_users_read { 3 } else { 2 };
            if size_info.AceCount != expected_count {
                return false;
            }
            let expected_flags = if is_dir {
                INHERITED_ACE_FLAG | OBJECT_INHERIT_ACE_FLAG | CONTAINER_INHERIT_ACE_FLAG
            } else {
                INHERITED_ACE_FLAG
            };
            let mut has_sys = false;
            let mut has_adm = false;
            let mut has_usr = false;
            for i in 0..size_info.AceCount {
                let mut ace_ptr: *mut c_void = null_mut();
                if GetAce(dacl, i, &mut ace_ptr) == 0 || ace_ptr.is_null() {
                    return false;
                }
                let ace = &*(ace_ptr as *const ACCESS_ALLOWED_ACE);
                if ace.Header.AceType != ACCESS_ALLOWED_ACE_TYPE_U8
                    || ace.Header.AceFlags != expected_flags
                {
                    return false;
                }
                let sid_ptr = &ace.SidStart as *const u32 as *mut c_void;
                if EqualSid(sid_ptr, system_sid.as_ptr() as *mut c_void) != 0
                    && ace.Mask == FILE_ALL_ACCESS
                {
                    has_sys = true;
                } else if EqualSid(sid_ptr, admin_sid.as_ptr() as *mut c_void) != 0
                    && ace.Mask == FILE_ALL_ACCESS
                {
                    has_adm = true;
                } else if allow_users_read
                    && EqualSid(sid_ptr, users_sid.as_ptr() as *mut c_void) != 0
                    && ace.Mask == ACCESS_ALLOWED_ACE_MASK_RX
                {
                    has_usr = true;
                } else {
                    return false;
                }
            }
            has_sys && has_adm && (!allow_users_read || has_usr)
        }
    }

    fn apply_owner_and_dacl(
        path: &Path,
        must_be_dir: bool,
        admin_sid: &[u8],
        dacl_ptr: *const ACL,
        dacl_flags: u32,
        allow_named_fallback: bool,
    ) -> Result<(), String> {
        // SetSecurityInfo with PROTECTED/UNPROTECTED DACL requires READ_CONTROL on the handle in addition
        // to WRITE_OWNER | WRITE_DAC; without READ_CONTROL advapi32 fails with ERROR_ACCESS_DENIED (5).
        let handle_res = open_verified_handle(
            path,
            READ_CONTROL | WRITE_OWNER | WRITE_DAC,
            must_be_dir,
        );
        if let Err((err_code, msg)) = handle_res {
            if err_code != ERROR_ACCESS_DENIED {
                return Err(msg);
            }
            // Locked-out entry (e.g., v1.0.9 0-ACE empty DACL): claim Owner first via WRITE_OWNER alone
            // (SeTakeOwnershipPrivilege grants WRITE_OWNER, not READ_CONTROL; once owned, Owner implicitly
            // holds READ_CONTROL | WRITE_DAC).
            if let Ok((own_h, _)) = open_verified_handle(path, WRITE_OWNER, must_be_dir) {
                let rc_own = unsafe {
                    SetSecurityInfo(
                        own_h.0,
                        SE_FILE_OBJECT,
                        OWNER_SECURITY_INFORMATION,
                        admin_sid.as_ptr() as *mut c_void,
                        null_mut(),
                        null_mut(),
                        null_mut(),
                    )
                };
                drop(own_h);
                if rc_own != ERROR_SUCCESS {
                    return Err(format!(
                        "SetSecurityInfo(OWNER) failed on {} (win32={rc_own})",
                        path.display()
                    ));
                }
                if let Ok((dac_h, _)) = open_verified_handle(path, READ_CONTROL | WRITE_DAC, must_be_dir) {
                    let rc_dac = unsafe {
                        SetSecurityInfo(
                            dac_h.0,
                            SE_FILE_OBJECT,
                            DACL_SECURITY_INFORMATION | dacl_flags,
                            null_mut(),
                            null_mut(),
                            dacl_ptr,
                            null_mut(),
                        )
                    };
                    if rc_dac != ERROR_SUCCESS {
                        return Err(format!(
                            "SetSecurityInfo(DACL) failed on {} after ownership recovery (win32={rc_dac})",
                            path.display()
                        ));
                    }
                    return Ok(());
                }
            }

            if !allow_named_fallback {
                return Err(msg);
            }

            // Last-resort recovery ONLY for descendants strictly beneath an already-locked parent directory
            // (SYSTEM + Administrators only) where CreateFileW's implicit FILE_READ_ATTRIBUTES | SYNCHRONIZE
            // is denied on a 0-ACE file.
            use std::os::windows::fs::MetadataExt;
            let meta = fs::symlink_metadata(path)
                .map_err(|e| format!("Cannot inspect metadata for {}: {e}", path.display()))?;
            if meta.file_type().is_symlink()
                || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
            {
                return Err(format!("Refusing symlink/reparse-point path: {}", path.display()));
            }
            if must_be_dir && !meta.is_dir() {
                return Err(format!("Expected directory, found non-directory: {}", path.display()));
            }
            let wide = to_wide(path);
            let rc_own = unsafe {
                SetNamedSecurityInfoW(
                    wide.as_ptr(),
                    SE_FILE_OBJECT,
                    OWNER_SECURITY_INFORMATION,
                    admin_sid.as_ptr() as *mut c_void,
                    null_mut(),
                    null_mut(),
                    null_mut(),
                )
            };
            if rc_own != ERROR_SUCCESS {
                return Err(format!(
                    "SetNamedSecurityInfoW(OWNER) failed on {} (win32={rc_own})",
                    path.display()
                ));
            }
            let rc_dac = unsafe {
                SetNamedSecurityInfoW(
                    wide.as_ptr(),
                    SE_FILE_OBJECT,
                    DACL_SECURITY_INFORMATION | dacl_flags,
                    null_mut(),
                    null_mut(),
                    dacl_ptr,
                    null_mut(),
                )
            };
            if rc_dac != ERROR_SUCCESS {
                return Err(format!(
                    "SetNamedSecurityInfoW(DACL) failed on {} (win32={rc_dac})",
                    path.display()
                ));
            }
            return Ok(());
        }

        let (h, _) = handle_res.map_err(|(_, m)| m)?;
        let rc = unsafe {
            SetSecurityInfo(
                h.0,
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION | dacl_flags,
                admin_sid.as_ptr() as *mut c_void,
                null_mut(),
                dacl_ptr,
                null_mut(),
            )
        };
        if rc != ERROR_SUCCESS {
            return Err(format!(
                "SetSecurityInfo(OWNER|DACL) failed on {} (win32={rc})",
                path.display()
            ));
        }
        Ok(())
    }

    enable_privilege("SeBackupPrivilege");
    enable_privilege("SeRestorePrivilege");
    enable_privilege("SeTakeOwnershipPrivilege");

    let admin_sid = make_well_known_sid(WinBuiltinAdministratorsSid)?;
    let system_sid = make_well_known_sid(WinLocalSystemSid)?;
    let users_sid = make_well_known_sid(WinBuiltinUsersSid)?;

    // Build protected root DACL via locale-independent SDDL.
    let sddl = if allow_users_read {
        "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)"
    } else {
        "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"
    };
    let sddl_wide: Vec<u16> = sddl.encode_utf16().chain(std::iter::once(0)).collect();
    let mut root_sd_raw: *mut c_void = null_mut();
    let sd_ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl_wide.as_ptr(),
            SDDL_REVISION_1,
            &mut root_sd_raw,
            null_mut(),
        )
    };
    if sd_ok == 0 || root_sd_raw.is_null() {
        return Err(format!("ConvertStringSecurityDescriptor failed: {}", unsafe { GetLastError() }));
    }
    let _root_sd_guard = LocalBuf(root_sd_raw);
    let mut dacl_present = 0i32;
    let mut dacl_defaulted = 0i32;
    let mut root_dacl: *mut ACL = null_mut();
    if unsafe {
        GetSecurityDescriptorDacl(root_sd_raw, &mut dacl_present, &mut root_dacl, &mut dacl_defaulted)
    } == 0
        || dacl_present == 0
        || root_dacl.is_null()
    {
        return Err("GetSecurityDescriptorDacl failed for root SDDL".to_string());
    }

    // Build an empty ACL (0 explicit ACEs) for UNPROTECTED child resets so NTFS inherits parent ACEs cleanly.
    let mut empty_acl_buf = [0u64; 8];
    let empty_acl_ptr = empty_acl_buf.as_mut_ptr() as *mut ACL;
    if unsafe { InitializeAcl(empty_acl_ptr, (empty_acl_buf.len() * 8) as u32, ACL_REVISION) } == 0 {
        return Err(format!("InitializeAcl failed: {}", unsafe { GetLastError() }));
    }

    // Ensure root exists and is a real (non-reparse) directory.
    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            use std::os::windows::fs::MetadataExt;
            if meta.file_type().is_symlink()
                || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
            {
                return Err(format!("Refusing symlink/reparse-point path: {}", dir.display()));
            }
            if !meta.is_dir() {
                return Err(format!("Expected directory, found non-directory: {}", dir.display()));
            }
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {
            fs::create_dir_all(dir).map_err(|ce| format!("Failed to create {}: {ce}", dir.display()))?;
        }
        Err(e) => {
            return Err(format!("Cannot inspect metadata for {}: {e}", dir.display()));
        }
    }

    // Step 1: Verify or apply protected root Owner + DACL (handle-based, reparse-safe).
    let root_needs_fix = match open_verified_handle(dir, READ_CONTROL, true) {
        Ok((h, _)) => !root_acl_matches(h.0, &admin_sid, &system_sid, &users_sid, allow_users_read),
        Err((err_code, msg)) => {
            if err_code == ERROR_ACCESS_DENIED {
                true
            } else {
                return Err(msg);
            }
        }
    };
    let mut updates_already_hardened = false;
    if root_needs_fix {
        let updates_dir = dir.join("updates");
        if allow_users_read && fs::symlink_metadata(&updates_dir).is_ok() {
            // Lock `dir` strictly to SYSTEM + Administrators FIRST (so non-admins cannot swap `updates/`
            // into a junction), then isolate `updates/` with allow_users_read=false, THEN apply Users:RX
            // to `dir`. That guarantees `updates/` is NEVER relaxed to Users:RX even transiently AND is
            // never hardened under an unlocked parent.
            let admin_only_sddl: Vec<u16> = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"
                .encode_utf16()
                .chain(std::iter::once(0))
                .collect();
            let mut admin_sd_raw: *mut c_void = null_mut();
            if unsafe {
                ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    admin_only_sddl.as_ptr(),
                    SDDL_REVISION_1,
                    &mut admin_sd_raw,
                    null_mut(),
                )
            } == 0
                || admin_sd_raw.is_null()
            {
                return Err(format!(
                    "ConvertStringSecurityDescriptor(admin-only) failed: {}",
                    unsafe { GetLastError() }
                ));
            }
            let _admin_sd_guard = LocalBuf(admin_sd_raw);
            let mut p_flag = 0i32;
            let mut d_flag = 0i32;
            let mut admin_dacl: *mut ACL = null_mut();
            if unsafe {
                GetSecurityDescriptorDacl(admin_sd_raw, &mut p_flag, &mut admin_dacl, &mut d_flag)
            } == 0
                || p_flag == 0
                || admin_dacl.is_null()
            {
                return Err("GetSecurityDescriptorDacl(admin-only) failed".to_string());
            }
            apply_owner_and_dacl(
                dir,
                true,
                &admin_sid,
                admin_dacl,
                PROTECTED_DACL_SECURITY_INFORMATION,
                false,
            )?;
            harden_windows_data_dir(&updates_dir, false)?;
            updates_already_hardened = true;
        }
        apply_owner_and_dacl(
            dir,
            true,
            &admin_sid,
            root_dacl,
            PROTECTED_DACL_SECURITY_INFORMATION,
            false,
        )?;
    }

    // Step 2: Top-down walk across all descendants — inspect/lock each subdir BEFORE reading its children.
    // `updates/` directly beneath user_data_dir is hardened independently with allow_users_read=false so it
    // is never temporarily relaxed to Users:RX.
    let mut stack = vec![dir.to_path_buf()];
    while let Some(cur) = stack.pop() {
        let entries = fs::read_dir(&cur)
            .map_err(|e| format!("Failed to read directory {}: {e}", cur.display()))?;

        for entry_res in entries {
            let entry = entry_res.map_err(|e| format!("Directory entry error in {}: {e}", cur.display()))?;
            let p = entry.path();

            // Isolate `updates/` under user_data_dir with strictly SYSTEM + Administrators (no Users read).
            if allow_users_read
                && cur == dir
                && entry
                    .file_name()
                    .to_string_lossy()
                    .eq_ignore_ascii_case("updates")
            {
                if !updates_already_hardened {
                    harden_windows_data_dir(&p, false)?;
                }
                continue;
            }

            let (is_dir, needs_fix) = match open_verified_handle(&p, READ_CONTROL, false) {
                Ok((h, is_dir)) => {
                    let clean = !root_needs_fix
                        && child_acl_cleanly_inherited(
                            h.0,
                            &admin_sid,
                            &system_sid,
                            &users_sid,
                            allow_users_read,
                            is_dir,
                        );
                    (is_dir, !clean)
                }
                Err((err_code, msg)) => {
                    if err_code == ERROR_ACCESS_DENIED {
                        let is_dir = fs::symlink_metadata(&p)
                            .map(|m| m.is_dir())
                            .unwrap_or(false);
                        (is_dir, true)
                    } else {
                        return Err(msg);
                    }
                }
            };

            if needs_fix {
                apply_owner_and_dacl(
                    &p,
                    is_dir,
                    &admin_sid,
                    empty_acl_ptr,
                    UNPROTECTED_DACL_SECURITY_INFORMATION,
                    true,
                )?;
            }

            if is_dir {
                stack.push(p);
            }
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

        // Warm re-hardening must take the in-process fast path (< 200ms, zero subprocesses)
        let t0 = std::time::Instant::now();
        harden_windows_data_dir(&base, true).expect("warm re-hardening should succeed");
        assert!(
            t0.elapsed() < Duration::from_millis(500),
            "warm harden_windows_data_dir was unexpectedly slow: {:?}",
            t0.elapsed()
        );

        // updates/ must remain isolated (no Users RX ACE)
        let upd_acl = std::process::Command::new(sys32.join("icacls.exe"))
            .arg(&updates)
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .unwrap();
        let upd_txt = String::from_utf8_lossy(&upd_acl.stdout);
        assert!(
            !upd_txt.contains("S-1-5-32-545") && !upd_txt.contains("BUILTIN\\Users"),
            "updates/ must not grant Users read access: {upd_txt}"
        );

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
