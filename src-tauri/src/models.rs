use serde::{Deserialize, Deserializer, Serialize, Serializer};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum FilterMode {
    #[default]
    Disabled = 0,
    Auto = 1,
    Manual = 2,
}

impl FilterMode {
    pub fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::Auto,
            2 => Self::Manual,
            _ => Self::Disabled,
        }
    }

    pub fn as_u8(self) -> u8 {
        match self {
            Self::Disabled => 0,
            Self::Auto => 1,
            Self::Manual => 2,
        }
    }
}

impl Serialize for FilterMode {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_u8(self.as_u8())
    }
}

impl<'de> Deserialize<'de> for FilterMode {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Repr {
            Num(u8),
            Str(String),
        }

        match Repr::deserialize(deserializer)? {
            Repr::Num(n) => Ok(Self::from_u8(n)),
            Repr::Str(s) => match s.to_ascii_lowercase().as_str() {
                "auto" | "1" => Ok(Self::Auto),
                "manual" | "2" => Ok(Self::Manual),
                _ => Ok(Self::Disabled),
            },
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ScanMode {
    Fast,
    Smart,
    Deep,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct AppConfig {
    pub active_strategy: String,
    pub custom_strategy: String,
    pub filter_mode: FilterMode,
    pub dnscrypt_installed: bool,
    pub dnscrypt_server: String,
    pub language: String,
    pub deleted_presets: Vec<String>,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            active_strategy: "Türkiye Çift Profil (Discord + Web/Roblox)".to_string(),
            custom_strategy: String::new(),
            filter_mode: FilterMode::Disabled,
            dnscrypt_installed: false,
            dnscrypt_server: "Google".to_string(),
            language: "tr".to_string(),
            deleted_presets: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CustomProfile {
    #[serde(rename = "name")]
    pub name: String,
    #[serde(rename = "parameters")]
    pub parameters: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PresetEntry {
    pub id: String,
    pub is_custom: bool,
    pub is_file: bool,
    pub strategy: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DashboardState {
    pub is_process_running: bool,
    pub is_service_running: bool,
    pub is_service_installed: bool,
    pub is_dnscrypt_running: bool,
    pub is_lan_active: bool,
    pub dns_summary: String,
    pub dns_is_warning: bool,
    pub windivert_present: bool,
    pub current_version: String,
    pub active_strategy: String,
    pub filter_mode: FilterMode,
    pub dnscrypt_server: String,
    pub language: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DnsDomainCheck {
    pub domain: String,
    pub ips: Vec<String>,
    pub elapsed_ms: u64,
    pub poisoned: bool,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DnsDiagnosticResult {
    pub is_poisoned: bool,
    pub elapsed_ms: u64,
    pub successful_tests: usize,
    pub total_tests: usize,
    pub checks: Vec<DnsDomainCheck>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TrafficSnapshot {
    pub down_bytes_per_sec: u64,
    pub up_bytes_per_sec: u64,
    pub is_active: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ConsoleLogSnapshot {
    pub content: String,
    pub file_path: String,
    pub file_size: u64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateCheckResult {
    pub has_update: bool,
    pub current_version: String,
    pub latest_version: String,
    pub release_notes: String,
    pub release_url: String,
    pub download_url: Option<String>,
    pub asset_name: Option<String>,
    pub asset_size: Option<u64>,
    pub expected_sha256: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateProgressEvent {
    pub stage: String, // "downloading" | "verifying" | "installing"
    pub downloaded_bytes: u64,
    pub total_bytes: u64,
    pub percent: u8,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SystemInfo {
    pub version: String,
    pub platform: String,
    pub arch: String,
    pub runtime: String,
    pub core: String,
    pub config_dir: String,
    pub data_dir: String,
    pub bin_ready: bool,
    pub cygwin_ready: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BlockcheckEvent {
    pub kind: String, // "line" | "done" | "cancelled" | "error"
    pub line: Option<String>,
    pub strategies: Vec<String>,
}
