use std::fs;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use regex::Regex;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use tracing::{info, warn};

use crate::models::{UpdateCheckResult, UpdateProgressEvent};

pub const REPO_URL: &str = "https://github.com/mattmurdock0011/ZapretDPI-TR-Rust";
const LATEST_RELEASE_API: &str =
    "https://api.github.com/repos/mattmurdock0011/ZapretDPI-TR-Rust/releases/latest";
const ALLOWED_DOWNLOAD_PREFIX: &str =
    "https://github.com/mattmurdock0011/ZapretDPI-TR-Rust/releases/download/";

#[derive(Deserialize)]
struct GithubAsset {
    name: String,
    size: u64,
    browser_download_url: String,
    digest: Option<String>,
}

#[derive(Deserialize)]
struct GithubRelease {
    tag_name: Option<String>,
    body: Option<String>,
    html_url: Option<String>,
    #[serde(default)]
    assets: Vec<GithubAsset>,
}

pub fn current_version() -> String {
    format!("v{}", env!("CARGO_PKG_VERSION"))
}

fn select_platform_asset(assets: &[GithubAsset]) -> Option<&GithubAsset> {
    #[cfg(target_os = "windows")]
    {
        assets
            .iter()
            .find(|a| {
                let l = a.name.to_ascii_lowercase();
                l.ends_with("x64-setup.exe") || l.ends_with("-setup.exe")
            })
            .or_else(|| {
                assets
                    .iter()
                    .find(|a| a.name.to_ascii_lowercase().ends_with(".exe"))
            })
    }
    #[cfg(target_os = "macos")]
    {
        let arch_hint = if cfg!(target_arch = "aarch64") {
            "aarch64"
        } else {
            "x64"
        };
        assets
            .iter()
            .find(|a| {
                let l = a.name.to_ascii_lowercase();
                l.ends_with(".dmg") && (l.contains(arch_hint) || l.contains("universal"))
            })
            .or_else(|| {
                assets
                    .iter()
                    .find(|a| a.name.to_ascii_lowercase().ends_with(".dmg"))
            })
    }
    #[cfg(target_os = "linux")]
    {
        // Detect how ZapretDPI-TR was installed on Linux so we download the matching package format.
        let preferred = if std::env::var_os("APPIMAGE").is_some() {
            [".appimage", ".deb", ".rpm"]
        } else {
            let cur_exe = std::env::current_exe().ok();
            let owned_by_dpkg = cur_exe.as_ref().is_some_and(|p| {
                Command::new("dpkg")
                    .arg("-S")
                    .arg(p)
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status()
                    .map(|s| s.success())
                    .unwrap_or(false)
            });
            let owned_by_rpm = !owned_by_dpkg
                && cur_exe.as_ref().is_some_and(|p| {
                    Command::new("rpm")
                        .arg("-qf")
                        .arg(p)
                        .stdout(Stdio::null())
                        .stderr(Stdio::null())
                        .status()
                        .map(|s| s.success())
                        .unwrap_or(false)
                });
            if owned_by_dpkg {
                [".deb", ".appimage", ".rpm"]
            } else if owned_by_rpm {
                [".rpm", ".appimage", ".deb"]
            } else {
                [".appimage", ".deb", ".rpm"]
            }
        };
        for ext in preferred {
            if let Some(a) = assets
                .iter()
                .find(|a| a.name.to_ascii_lowercase().ends_with(ext))
            {
                return Some(a);
            }
        }
        None
    }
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

    let notes = release.body.unwrap_or_default();
    let asset = select_platform_asset(&release.assets);

    let (download_url, asset_name, asset_size, expected_sha256) = if let Some(a) = asset {
        let mut sha = parse_github_digest(a.digest.as_deref())
            .or_else(|| extract_sha256_from_notes(&notes, &a.name));
        if sha.is_none() {
            if let Some(sums) = release
                .assets
                .iter()
                .find(|x| x.name.eq_ignore_ascii_case("SHA256SUMS.txt"))
                .filter(|x| is_trusted_release_url(&x.browser_download_url, "SHA256SUMS.txt"))
            {
                if let Ok(resp) = client.get(&sums.browser_download_url).send().await {
                    if resp.status().is_success() {
                        if let Ok(text) = resp.text().await {
                            sha = extract_sha256_from_notes(&text, &a.name);
                        }
                    }
                }
            }
        }
        (
            Some(a.browser_download_url.clone()),
            Some(a.name.clone()),
            Some(a.size),
            sha,
        )
    } else {
        (None, None, None, None)
    };

    let safe_release_url = release
        .html_url
        .filter(|u| {
            reqwest::Url::parse(u).ok().is_some_and(|p| {
                p.as_str() == REPO_URL || p.as_str().starts_with(&format!("{REPO_URL}/"))
            })
        })
        .unwrap_or_else(|| format!("{REPO_URL}/releases/latest"));

    Ok(UpdateCheckResult {
        has_update,
        current_version: cur,
        latest_version: latest_display,
        release_notes: notes,
        release_url: safe_release_url,
        download_url,
        asset_name,
        asset_size,
        expected_sha256,
    })
}

fn is_allowed_asset_ext(name: &str) -> bool {
    let l = name.to_ascii_lowercase();
    #[cfg(target_os = "windows")]
    {
        l.ends_with(".exe")
    }
    #[cfg(target_os = "macos")]
    {
        l.ends_with(".dmg")
    }
    #[cfg(target_os = "linux")]
    {
        l.ends_with(".appimage") || l.ends_with(".deb") || l.ends_with(".rpm")
    }
}

fn is_trusted_release_url(raw_url: &str, expected_filename: &str) -> bool {
    let Ok(parsed) = reqwest::Url::parse(raw_url) else {
        return false;
    };
    if parsed.scheme() != "https"
        || parsed.host_str() != Some("github.com")
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return false;
    }
    // Check normalized URL (after RFC 3986 dot-segment removal) so `..` path traversal cannot escape our repo!
    if !parsed.as_str().starts_with(ALLOWED_DOWNLOAD_PREFIX) {
        return false;
    }
    parsed
        .path_segments()
        .and_then(|mut segs| segs.next_back())
        .is_some_and(|last| last == expected_filename)
}

pub async fn download_and_launch_installer<F>(
    update_dir: &std::path::Path,
    download_url: &str,
    asset_name: &str,
    expected_sha256: Option<&str>,
    on_progress: F,
) -> Result<bool, String>
where
    F: Fn(UpdateProgressEvent) + Send + Sync,
{
    if asset_name.is_empty()
        || !is_allowed_asset_ext(asset_name)
        || asset_name.contains(['/', '\\', ':', '*', '?', '"', '<', '>', '|'])
        || asset_name.contains("..")
    {
        return Err("INVALID_ASSET_NAME".to_string());
    }
    if !is_trusted_release_url(download_url, asset_name) {
        return Err("INVALID_UPDATE_URL".to_string());
    }

    #[cfg(windows)]
    {
        let dir_owned = update_dir.to_path_buf();
        tokio::task::spawn_blocking(move || crate::config::harden_windows_data_dir(&dir_owned, false))
            .await
            .map_err(|e| e.to_string())??;
    }
    #[cfg(not(windows))]
    {
        tokio::fs::create_dir_all(update_dir)
            .await
            .map_err(|e| format!("Failed to create update dir: {e}"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(update_dir, fs::Permissions::from_mode(0o700));
        }
    }

    let part_path = update_dir.join(format!("{asset_name}.part"));
    let final_path = update_dir.join(asset_name);
    let _ = tokio::fs::remove_file(&part_path).await;
    let _ = tokio::fs::remove_file(&final_path).await;

    info!("Downloading update from {}", download_url);
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(300))
        .user_agent("ZapretDPI-TR-Updater")
        .build()
        .map_err(|e| e.to_string())?;

    // Resolve expected SHA-256 (fail closed — never launch an unverified installer).
    let mut resolved_sha = expected_sha256
        .map(str::trim)
        .filter(|s| s.len() == 64 && s.chars().all(|c| c.is_ascii_hexdigit()))
        .map(str::to_ascii_lowercase);
    if resolved_sha.is_none() {
        if let Some((base_dir, _)) = download_url.rsplit_once('/') {
            let sums_url = format!("{base_dir}/SHA256SUMS.txt");
            if is_trusted_release_url(&sums_url, "SHA256SUMS.txt") {
                if let Ok(sums_resp) = client.get(&sums_url).send().await {
                    if sums_resp.status().is_success() {
                        if let Ok(text) = sums_resp.text().await {
                            resolved_sha = extract_sha256_from_notes(&text, asset_name);
                        }
                    }
                }
            }
        }
    }
    let Some(expected_hash) = resolved_sha else {
        return Err(
            "SHA256_MISSING: Release checksum unavailable; aborting automatic install for security."
                .to_string(),
        );
    };

    let mut resp = client
        .get(download_url)
        .send()
        .await
        .map_err(|e| format!("Download request failed: {e}"))?;

    if !resp.status().is_success() {
        return Err(format!("Download HTTP {}", resp.status()));
    }

    struct PartFileGuard {
        path: Option<std::path::PathBuf>,
    }
    impl Drop for PartFileGuard {
        fn drop(&mut self) {
            if let Some(ref p) = self.path {
                let _ = fs::remove_file(p);
            }
        }
    }

    use tokio::io::AsyncWriteExt;

    let total_bytes = resp.content_length().unwrap_or(0);
    let mut downloaded_bytes = 0u64;
    let mut hasher = Sha256::new();
    let mut file = tokio::fs::File::create(&part_path)
        .await
        .map_err(|e| format!("File create failed: {e}"))?;
    let mut part_guard = PartFileGuard {
        path: Some(part_path.clone()),
    };
    let mut last_emit = Instant::now();

    on_progress(UpdateProgressEvent {
        stage: "downloading".to_string(),
        downloaded_bytes: 0,
        total_bytes,
        percent: 0,
    });

    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| format!("Download interrupted: {e}"))?
    {
        file.write_all(&chunk)
            .await
            .map_err(|e| format!("Disk write failed: {e}"))?;
        hasher.update(&chunk);
        downloaded_bytes = downloaded_bytes.saturating_add(chunk.len() as u64);

        if last_emit.elapsed() >= Duration::from_millis(120) {
            let percent = downloaded_bytes
                .saturating_mul(100)
                .checked_div(total_bytes)
                .map_or(0, |p| p.min(100) as u8);
            on_progress(UpdateProgressEvent {
                stage: "downloading".to_string(),
                downloaded_bytes,
                total_bytes,
                percent,
            });
            last_emit = Instant::now();
        }
    }

    file.flush()
        .await
        .map_err(|e| format!("File flush failed: {e}"))?;
    drop(file);

    on_progress(UpdateProgressEvent {
        stage: "verifying".to_string(),
        downloaded_bytes,
        total_bytes: total_bytes.max(downloaded_bytes),
        percent: 100,
    });

    let actual_sha256 = to_lower_hex(&hasher.finalize());
    if !actual_sha256.eq_ignore_ascii_case(&expected_hash) {
        let _ = tokio::fs::remove_file(&part_path).await;
        warn!(
            "Update SHA-256 mismatch! expected={} actual={}",
            expected_hash, actual_sha256
        );
        return Err(format!(
            "SHA256_MISMATCH: expected {expected_hash}, got {actual_sha256}"
        ));
    }
    info!("Update SHA-256 verified: {}", actual_sha256);

    tokio::fs::rename(&part_path, &final_path)
        .await
        .map_err(|e| format!("Rename failed: {e}"))?;
    part_guard.path = None;

    on_progress(UpdateProgressEvent {
        stage: "installing".to_string(),
        downloaded_bytes,
        total_bytes: total_bytes.max(downloaded_bytes),
        percent: 100,
    });

    #[cfg(target_os = "windows")]
    {
        info!("Launching NSIS updater: {} /P /UPDATE /R", final_path.display());
        Command::new(&final_path)
            .args(["/P", "/UPDATE", "/R"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| format!("Failed to launch installer: {e}"))?;
        Ok(true)
    }

    #[cfg(target_os = "macos")]
    {
        info!("Opening downloaded macOS DMG: {}", final_path.display());
        Command::new("open")
            .arg(&final_path)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| format!("Failed to open DMG: {e}"))?;
        Ok(false)
    }

    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::PermissionsExt;
        let lower = asset_name.to_ascii_lowercase();
        if lower.ends_with(".appimage") {
            let _ = fs::set_permissions(&final_path, fs::Permissions::from_mode(0o755));
        }
        info!("Opening downloaded Linux update: {}", final_path.display());
        let target = if lower.ends_with(".deb") || lower.ends_with(".rpm") {
            final_path.as_path()
        } else {
            update_dir
        };
        Command::new("xdg-open")
            .arg(target)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| format!("Failed to open update: {e}"))?;
        Ok(false)
    }
}

fn to_lower_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

fn parse_github_digest(digest: Option<&str>) -> Option<String> {
    let d = digest?.trim();
    let hex = d.strip_prefix("sha256:").or_else(|| d.strip_prefix("SHA256:"))?;
    if hex.len() == 64 && hex.chars().all(|c| c.is_ascii_hexdigit()) {
        Some(hex.to_ascii_lowercase())
    } else {
        None
    }
}

fn extract_sha256_from_notes(notes: &str, asset_name: &str) -> Option<String> {
    let re = Regex::new(r"\b([0-9a-fA-F]{64})\b").ok()?;
    for line in notes.lines() {
        if line.contains(asset_name) {
            if let Some(cap) = re.captures(line) {
                return Some(cap[1].to_ascii_lowercase());
            }
        }
    }
    None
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
        _ => !latest
            .trim_start_matches(['v', 'V'])
            .eq_ignore_ascii_case(current.trim_start_matches(['v', 'V'])),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_semver_and_digest() {
        assert!(is_newer_version("v1.0.2", "v1.0.1"));
        assert!(!is_newer_version("v1.0.1", "v1.0.1"));
        assert!(!is_newer_version("v1.0.0", "v1.0.1"));
        let sha = "7a2f8415304efc9d56565a87dbb6473f158c363eaa23c439b9f4d318b346e367";
        assert_eq!(
            parse_github_digest(Some(&format!("sha256:{sha}"))).as_deref(),
            Some(sha)
        );
        let note = format!("| `ZapretDPI-TR_1.0.1_x64-setup.exe` | `{sha}` |");
        assert_eq!(
            extract_sha256_from_notes(&note, "ZapretDPI-TR_1.0.1_x64-setup.exe").as_deref(),
            Some(sha)
        );
        assert!(is_trusted_release_url(
            "https://github.com/mattmurdock0011/ZapretDPI-TR-Rust/releases/download/v1.0.5/ZapretDPI-TR_1.0.5_x64-setup.exe",
            "ZapretDPI-TR_1.0.5_x64-setup.exe"
        ));
        assert!(!is_trusted_release_url(
            "https://github.com/mattmurdock0011/ZapretDPI-TR-Rust/releases/download/../../../../attacker/repo/releases/download/v1/evil.exe",
            "evil.exe"
        ));
    }
}
