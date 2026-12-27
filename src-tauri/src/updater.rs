use std::time::Duration;

use serde::Deserialize;

use crate::models::UpdateCheckResult;

pub const REPO_URL: &str = "https://github.com/mattmurdock0011/ZapretDPI-TR-Rust";
const LATEST_RELEASE_API: &str =
    "https://api.github.com/repos/mattmurdock0011/ZapretDPI-TR-Rust/releases/latest";

#[derive(Deserialize)]
struct GithubRelease {
    tag_name: Option<String>,
    body: Option<String>,
    html_url: Option<String>,
}

pub fn current_version() -> String {
    format!("v{}", env!("CARGO_PKG_VERSION"))
}

pub async fn check_for_updates() -> Result<UpdateCheckResult, String> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(15))
        .user_agent("ZapretDPI-TR-Client")
        .build()
        .map_err(|e| e.to_string())?;

    let resp = client
        .get(LATEST_RELEASE_API)
        .header("Accept", "application/vnd.github+json")
        .send()
        .await
        .map_err(|e| e.to_string())?;

    if !resp.status().is_success() {
        return Err(format!("GitHub API HTTP {}", resp.status()));
    }

    let release: GithubRelease = resp.json().await.map_err(|e| e.to_string())?;
    let latest_raw = release.tag_name.unwrap_or_default();
    let cur = current_version();
    let has_update = is_newer_version(&latest_raw, &cur);

    let latest_display = if latest_raw.starts_with('v') || latest_raw.starts_with('V') {
        latest_raw
    } else if latest_raw.is_empty() {
        cur.clone()
    } else {
        format!("v{latest_raw}")
    };

    Ok(UpdateCheckResult {
        has_update,
        current_version: cur,
        latest_version: latest_display,
        release_notes: release.body.unwrap_or_default(),
        release_url: release
            .html_url
            .unwrap_or_else(|| format!("{REPO_URL}/releases/latest")),
    })
}

fn parse_numeric_ver(tag: &str) -> Option<(u32, u32, u32, u32)> {
    let cleaned = tag.trim().trim_start_matches(['v', 'V']);
    let core = cleaned.split(['-', '+']).next().unwrap_or(cleaned);
    let mut parts = core.split('.').map(|p| p.parse::<u32>().ok());
    let major = parts.next()??;
    let minor = parts.next().unwrap_or(Some(0))?;
    let patch = parts.next().unwrap_or(Some(0))?;
    let build = parts.next().unwrap_or(Some(0))?;
    Some((major, minor, patch, build))
}

fn is_newer_version(latest: &str, current: &str) -> bool {
    if latest.trim().is_empty() {
        return false;
    }
    match (parse_numeric_ver(latest), parse_numeric_ver(current)) {
        (Some(l), Some(c)) => l > c,
        _ => !latest.trim_start_matches(['v', 'V']).eq_ignore_ascii_case(current.trim_start_matches(['v', 'V'])),
    }
}
