//! Opt-in update checks and verified release downloads.
//!
//! The check is off by default. When enabled, the daemon asks the public
//! GitHub repository for the latest release; until a release is published it
//! falls back to the workspace version in `Cargo.toml` on `main`.
//!
//! Installing an update is deliberately conservative: the release assets are
//! downloaded over HTTPS, every binary must match `SHA256SUMS` and carry a
//! valid SLH-DSA-SHA2-128s signature under the pinned release public key. The
//! first verified release pins that key; later releases must use the same key.
//! Binaries are staged under `<data-dir>/updates/<version>/bin`. When the
//! daemon's own directory is writable, existing binaries are replaced
//! atomically; otherwise the verified bundle is left staged for an operator.

use std::collections::HashMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use slh_dsa::signature::Verifier;
use slh_dsa::{Sha2_128s, Signature, VerifyingKey};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

pub const REPOSITORY: &str = "HartlessHero/L.O.T.U.S";
const RELEASES_LATEST_URL: &str =
    "https://api.github.com/repos/HartlessHero/L.O.T.U.S/releases/latest";
const MAIN_CARGO_URL: &str =
    "https://raw.githubusercontent.com/HartlessHero/L.O.T.U.S/main/Cargo.toml";
const UPDATE_FILE: &str = "update.json";
const RELEASE_KEY_FILE: &str = "update-release-key.pub";
const MAX_ASSET_BYTES: u64 = 64 * 1024 * 1024;
const MAX_SIGNATURE_BYTES: u64 = 1024 * 1024;
const MAX_KEY_BYTES: u64 = 64 * 1024;
pub const REQUIRED_BINARIES: [&str; 6] = [
    "lotus",
    "lotusd",
    "lotus-mcp",
    "lotus-exec",
    "lotus-verify",
    "lotus-release",
];

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct UpdateSettings {
    #[serde(default)]
    pub enabled: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct UpdateAsset {
    pub name: String,
    pub url: String,
    pub size: u64,
}

#[derive(Clone, Debug, Serialize)]
pub struct UpdateCheck {
    pub current_version: String,
    pub latest_version: Option<String>,
    pub update_available: bool,
    pub source: Option<String>,
    pub release_url: Option<String>,
    pub release_name: Option<String>,
    pub release_notes: Option<String>,
    pub published_at: Option<String>,
    pub assets: Vec<UpdateAsset>,
    pub signed_update: bool,
    pub error: Option<String>,
    pub checked_at: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct InstallResult {
    pub version: String,
    pub verified: bool,
    pub installed: bool,
    pub staged: bool,
    pub staged_dir: String,
    pub installed_dir: Option<String>,
    pub key_fingerprint: String,
    pub installed_binaries: Vec<String>,
    pub restart_required: bool,
    pub message: String,
}

struct Candidate {
    version: String,
    source: &'static str,
    release_url: Option<String>,
    release_name: Option<String>,
    release_notes: Option<String>,
    published_at: Option<String>,
    assets: Vec<UpdateAsset>,
}

pub fn current_version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

pub fn load_settings(data_dir: &Path) -> UpdateSettings {
    let path = data_dir.join(UPDATE_FILE);
    let Ok(text) = fs::read_to_string(&path) else {
        return UpdateSettings::default();
    };
    serde_json::from_str::<UpdateSettings>(&text).unwrap_or_else(|_| {
        eprintln!("update settings: ignoring malformed {}", path.display());
        UpdateSettings::default()
    })
}

pub fn save_settings(data_dir: &Path, settings: &UpdateSettings) -> Result<(), String> {
    let bytes = serde_json::to_vec_pretty(settings).map_err(|error| error.to_string())?;
    write_private_file(&data_dir.join(UPDATE_FILE), &bytes)
}

async fn http_client() -> Result<reqwest::Client, String> {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(15))
        .user_agent(format!("lotusd/{}", current_version()))
        .build()
        .map_err(|error| format!("update HTTP client: {error}"))
}

pub async fn check_for_update() -> UpdateCheck {
    let checked_at = now_rfc3339();
    let current = current_version().to_owned();
    let client = match http_client().await {
        Ok(client) => client,
        Err(error) => return error_check(&current, checked_at, &error),
    };

    let release_error = match fetch_latest_release(&client).await {
        Ok(Some(candidate)) => return build_check(current, candidate, checked_at),
        Ok(None) => None,
        Err(error) => Some(error),
    };

    match fetch_main_candidate(&client).await {
        Ok(candidate) => build_check(current, candidate, checked_at),
        Err(main_error) => {
            let error = match release_error {
                Some(release_error) => format!("{release_error}; fallback: {main_error}"),
                None => main_error,
            };
            error_check(&current, checked_at, &error)
        }
    }
}

fn error_check(current: &str, checked_at: String, error: &str) -> UpdateCheck {
    UpdateCheck {
        current_version: current.to_owned(),
        latest_version: None,
        update_available: false,
        source: None,
        release_url: None,
        release_name: None,
        release_notes: None,
        published_at: None,
        assets: Vec::new(),
        signed_update: false,
        error: Some(error.to_owned()),
        checked_at,
    }
}

fn build_check(current: String, candidate: Candidate, checked_at: String) -> UpdateCheck {
    let update_available = version_is_newer(&candidate.version, &current);
    let signed_update = candidate.source == "release" && has_signed_assets(&candidate.assets);
    UpdateCheck {
        current_version: current,
        latest_version: Some(candidate.version),
        update_available,
        source: Some(candidate.source.to_owned()),
        release_url: candidate.release_url,
        release_name: candidate.release_name,
        release_notes: candidate.release_notes,
        published_at: candidate.published_at,
        assets: candidate.assets,
        signed_update,
        error: None,
        checked_at,
    }
}

async fn fetch_latest_release(client: &reqwest::Client) -> Result<Option<Candidate>, String> {
    let response = client
        .get(RELEASES_LATEST_URL)
        .header(reqwest::header::ACCEPT, "application/vnd.github+json")
        .send()
        .await
        .map_err(|error| format!("GitHub releases request failed: {error}"))?;
    let status = response.status();
    if status == reqwest::StatusCode::NOT_FOUND {
        return Ok(None);
    }
    if !status.is_success() {
        return Err(format!("GitHub releases returned HTTP {}", status.as_u16()));
    }
    let bytes = response
        .bytes()
        .await
        .map_err(|error| format!("GitHub releases response failed: {error}"))?;
    parse_release(&bytes).map(Some)
}

async fn fetch_main_candidate(client: &reqwest::Client) -> Result<Candidate, String> {
    let response = client
        .get(MAIN_CARGO_URL)
        .send()
        .await
        .map_err(|error| format!("GitHub main version request failed: {error}"))?;
    if !response.status().is_success() {
        return Err(format!(
            "GitHub main version returned HTTP {}",
            response.status().as_u16()
        ));
    }
    let bytes = response
        .bytes()
        .await
        .map_err(|error| format!("GitHub main version response failed: {error}"))?;
    let text = String::from_utf8_lossy(&bytes);
    let version = parse_cargo_version(&text)?;
    Ok(Candidate {
        version,
        source: "main",
        release_url: Some(format!("https://github.com/{REPOSITORY}")),
        release_name: None,
        release_notes: Some("Latest version in the main branch.".to_owned()),
        published_at: None,
        assets: Vec::new(),
    })
}

fn parse_release(bytes: &[u8]) -> Result<Candidate, String> {
    let value: serde_json::Value = serde_json::from_slice(bytes)
        .map_err(|error| format!("bad GitHub release JSON: {error}"))?;
    let tag = value
        .get("tag_name")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| "GitHub release has no tag_name".to_owned())?;
    let version = normalize_version(tag)?;
    let release_url = value
        .get("html_url")
        .and_then(serde_json::Value::as_str)
        .map(str::to_owned);
    let release_name = value
        .get("name")
        .and_then(serde_json::Value::as_str)
        .filter(|name| !name.trim().is_empty())
        .map(str::to_owned);
    let release_notes = value
        .get("body")
        .and_then(serde_json::Value::as_str)
        .map(str::to_owned);
    let published_at = value
        .get("published_at")
        .and_then(serde_json::Value::as_str)
        .map(str::to_owned);
    let mut assets = Vec::new();
    if let Some(entries) = value.get("assets").and_then(serde_json::Value::as_array) {
        for asset in entries {
            let Some(name) = asset.get("name").and_then(serde_json::Value::as_str) else {
                continue;
            };
            let Some(url) = asset
                .get("browser_download_url")
                .and_then(serde_json::Value::as_str)
            else {
                continue;
            };
            let size = asset
                .get("size")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(0);
            assets.push(UpdateAsset {
                name: name.to_owned(),
                url: url.to_owned(),
                size,
            });
        }
    }
    Ok(Candidate {
        version,
        source: "release",
        release_url,
        release_name,
        release_notes,
        published_at,
        assets,
    })
}

fn parse_cargo_version(text: &str) -> Result<String, String> {
    let mut in_workspace_package = false;
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with('[') {
            in_workspace_package = line == "[workspace.package]";
            continue;
        }
        if in_workspace_package
            && line.starts_with("version")
            && let Some(value) = quoted_version(line)
        {
            return normalize_version(&value);
        }
    }
    Err("Cargo.toml has no workspace.package version".to_owned())
}

fn quoted_version(line: &str) -> Option<String> {
    let (_, rest) = line.split_once('=')?;
    let rest = rest.trim();
    let rest = rest.strip_prefix('"')?;
    let (value, _) = rest.split_once('"')?;
    Some(value.trim().to_owned())
}

fn normalize_version(raw: &str) -> Result<String, String> {
    let value = raw.trim();
    let value = value
        .strip_prefix('v')
        .or_else(|| value.strip_prefix('V'))
        .unwrap_or(value);
    if parse_version(value).is_none() {
        return Err(format!("invalid version: {raw}"));
    }
    Ok(value.to_owned())
}

fn has_signed_assets(assets: &[UpdateAsset]) -> bool {
    let has = |wanted: &str| assets.iter().any(|asset| asset.name == wanted);
    if !has("SHA256SUMS") || !has("release.pub") {
        return false;
    }
    REQUIRED_BINARIES
        .iter()
        .all(|name| has(name) && has(&format!("{name}.sig")))
}

#[derive(Debug, PartialEq, Eq)]
struct Version {
    major: u64,
    minor: u64,
    patch: u64,
    pre: Option<String>,
}

fn parse_version(raw: &str) -> Option<Version> {
    let value = raw.trim();
    let value = value
        .strip_prefix('v')
        .or_else(|| value.strip_prefix('V'))
        .unwrap_or(value);
    let value = value.split('+').next()?;
    let (core, pre) = match value.split_once('-') {
        Some((core, pre)) => (core, Some(pre.to_ascii_lowercase())),
        None => (value, None),
    };
    if core.is_empty() {
        return None;
    }
    let mut parts = core.split('.');
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next().unwrap_or("0").parse().ok()?;
    let patch = parts.next().unwrap_or("0").parse().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some(Version {
        major,
        minor,
        patch,
        pre,
    })
}

fn version_is_newer(candidate: &str, current: &str) -> bool {
    let Some(candidate) = parse_version(candidate) else {
        return false;
    };
    let Some(current) = parse_version(current) else {
        return false;
    };
    let candidate_core = (candidate.major, candidate.minor, candidate.patch);
    let current_core = (current.major, current.minor, current.patch);
    if candidate_core != current_core {
        return candidate_core > current_core;
    }
    match (candidate.pre.as_deref(), current.pre.as_deref()) {
        (None, Some(_)) => true,
        (Some(_), None) => false,
        (Some(left), Some(right)) => left > right,
        (None, None) => false,
    }
}

pub async fn install_update(check: &UpdateCheck, data_dir: &Path) -> Result<InstallResult, String> {
    if !check.update_available {
        return Err("no newer version is available".to_owned());
    }
    if !check.signed_update || check.source.as_deref() != Some("release") {
        return Err("the newest version has no signed release assets yet".to_owned());
    }
    let version = check
        .latest_version
        .as_deref()
        .ok_or_else(|| "update check has no version".to_owned())?
        .to_owned();
    if !safe_version(&version) {
        return Err("invalid release version".to_owned());
    }
    let assets: HashMap<&str, &UpdateAsset> = check
        .assets
        .iter()
        .map(|asset| (asset.name.as_str(), asset))
        .collect();
    let asset_url = |name: &str| -> Result<&str, String> {
        let asset = assets
            .get(name)
            .ok_or_else(|| format!("release is missing asset {name}"))?;
        if !allowed_asset_url(&asset.url) {
            return Err(format!(
                "release asset {name} is not hosted by this repository"
            ));
        }
        Ok(&asset.url)
    };

    let client = http_client().await?;
    let key_path = data_dir.join(RELEASE_KEY_FILE);
    let downloaded_pub = download(
        &client,
        asset_url("release.pub")?,
        MAX_KEY_BYTES,
        "release.pub",
    )
    .await?;
    let verifying = parse_verifying_key(&downloaded_pub)?;
    let pin_new_key = !key_path.exists();
    if key_path.exists() {
        let pinned =
            fs::read(&key_path).map_err(|error| format!("read {}: {error}", key_path.display()))?;
        if pinned != downloaded_pub {
            return Err(
                "release signing key does not match the pinned update-release-key.pub".to_owned(),
            );
        }
    }
    let key_fingerprint = sha256_hex(&downloaded_pub);

    let sums_bytes = download(
        &client,
        asset_url("SHA256SUMS")?,
        MAX_KEY_BYTES,
        "SHA256SUMS",
    )
    .await?;
    let sums = parse_sha256sums(&String::from_utf8_lossy(&sums_bytes));

    let updates_dir = data_dir.join("updates");
    fs::create_dir_all(&updates_dir)
        .map_err(|error| format!("create {}: {error}", updates_dir.display()))?;
    set_dir_mode(&updates_dir)?;
    let staging = updates_dir.join(format!("staging-{}", random_hex(8)));
    let staging_bin = staging.join("bin");
    fs::create_dir_all(&staging_bin)
        .map_err(|error| format!("create {}: {error}", staging_bin.display()))?;
    set_dir_mode(&staging)?;
    let result = stage_verified_assets(
        &client,
        &assets,
        &verifying,
        &sums,
        &staging_bin,
        &version,
        &key_fingerprint,
    )
    .await;
    let staged = match result {
        Ok(()) => staging,
        Err(error) => {
            let _ = fs::remove_dir_all(&staging);
            return Err(error);
        }
    };
    if pin_new_key && let Err(error) = write_private_file(&key_path, &downloaded_pub) {
        let _ = fs::remove_dir_all(&staged);
        return Err(error);
    }
    let final_dir = updates_dir.join(&version);
    if final_dir.exists() {
        fs::remove_dir_all(&final_dir)
            .map_err(|error| format!("replace {}: {error}", final_dir.display()))?;
    }
    fs::rename(&staged, &final_dir)
        .map_err(|error| format!("stage {}: {error}", final_dir.display()))?;
    let final_bin = final_dir.join("bin");

    let exe = std::env::current_exe().map_err(|error| format!("current executable: {error}"))?;
    let exe_dir = exe
        .parent()
        .ok_or_else(|| "current executable has no directory".to_owned())?
        .to_path_buf();
    let existing: Vec<&str> = REQUIRED_BINARIES
        .iter()
        .copied()
        .filter(|name| exe_dir.join(name).exists())
        .collect();
    let installed_binaries = if !existing.is_empty() && directory_writable(&exe_dir) {
        apply_staged(&final_bin, &exe_dir, &existing)?
    } else {
        Vec::new()
    };
    let installed = !installed_binaries.is_empty();
    let message = if installed {
        format!(
            "Verified update {} installed in {}. Restart lotusd to finish.",
            version,
            exe_dir.display()
        )
    } else {
        format!(
            "Verified update {} staged in {}. The daemon cannot replace binaries in {}; install the files in bin/ as an administrator and restart lotusd.",
            version,
            final_dir.display(),
            exe_dir.display()
        )
    };
    Ok(InstallResult {
        version,
        verified: true,
        installed,
        staged: !installed,
        staged_dir: final_dir.display().to_string(),
        installed_dir: if installed {
            Some(exe_dir.display().to_string())
        } else {
            None
        },
        key_fingerprint,
        installed_binaries,
        restart_required: installed,
        message,
    })
}

#[allow(clippy::too_many_arguments)]
async fn stage_verified_assets(
    client: &reqwest::Client,
    assets: &HashMap<&str, &UpdateAsset>,
    verifying: &VerifyingKey<Sha2_128s>,
    sums: &HashMap<String, String>,
    staging_bin: &Path,
    version: &str,
    key_fingerprint: &str,
) -> Result<(), String> {
    let mut hashes = serde_json::Map::new();
    for name in REQUIRED_BINARIES {
        let asset = assets
            .get(name)
            .ok_or_else(|| format!("release is missing asset {name}"))?;
        if !allowed_asset_url(&asset.url) {
            return Err(format!(
                "release asset {name} is not hosted by this repository"
            ));
        }
        let signature_asset = assets
            .get(format!("{name}.sig").as_str())
            .ok_or_else(|| format!("release is missing asset {name}.sig"))?;
        if !allowed_asset_url(&signature_asset.url) {
            return Err(format!(
                "release asset {name}.sig is not hosted by this repository"
            ));
        }
        let bytes = download(client, &asset.url, MAX_ASSET_BYTES, name).await?;
        let signature = download(
            client,
            &signature_asset.url,
            MAX_SIGNATURE_BYTES,
            &format!("{name}.sig"),
        )
        .await?;
        verify_binary(verifying, name, &bytes, &signature, sums)?;
        let hash = sha256_hex(&bytes);
        hashes.insert(name.to_owned(), serde_json::Value::String(hash));
        let path = staging_bin.join(name);
        let mut file = fs::File::create(&path)
            .map_err(|error| format!("create {}: {error}", path.display()))?;
        file.write_all(&bytes)
            .map_err(|error| format!("write {}: {error}", path.display()))?;
        file.sync_all()
            .map_err(|error| format!("sync {}: {error}", path.display()))?;
        set_binary_mode(&path)?;
    }
    let manifest = serde_json::json!({
        "version": version,
        "repository": REPOSITORY,
        "key_fingerprint": key_fingerprint,
        "verified_at": now_rfc3339(),
        "binaries": hashes,
    });
    let manifest_path = staging_bin
        .parent()
        .ok_or_else(|| "staging path has no parent".to_owned())?
        .join("manifest.json");
    write_private_file(
        &manifest_path,
        &serde_json::to_vec_pretty(&manifest).map_err(|error| error.to_string())?,
    )?;
    Ok(())
}

fn verify_binary(
    verifying: &VerifyingKey<Sha2_128s>,
    name: &str,
    bytes: &[u8],
    signature: &[u8],
    sums: &HashMap<String, String>,
) -> Result<(), String> {
    let expected = sums
        .get(name)
        .ok_or_else(|| format!("SHA256SUMS has no entry for {name}"))?;
    let actual = sha256_hex(bytes);
    if !actual.eq_ignore_ascii_case(expected) {
        return Err(format!("SHA-256 mismatch for {name}"));
    }
    let signature = Signature::<Sha2_128s>::try_from(signature)
        .map_err(|_| format!("malformed SLH-DSA signature for {name}"))?;
    verifying
        .verify(bytes, &signature)
        .map_err(|_| format!("SLH-DSA signature does not verify for {name}"))
}

fn parse_verifying_key(bytes: &[u8]) -> Result<VerifyingKey<Sha2_128s>, String> {
    VerifyingKey::<Sha2_128s>::try_from(bytes)
        .map_err(|_| "release.pub is not an SLH-DSA-SHA2-128s public key".to_owned())
}

fn parse_sha256sums(text: &str) -> HashMap<String, String> {
    let mut sums = HashMap::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.split_whitespace();
        let (Some(hash), Some(name)) = (parts.next(), parts.next()) else {
            continue;
        };
        let name = name.trim_start_matches('*');
        let base = name.rsplit('/').next().unwrap_or(name);
        if hash.len() == 64 && hash.chars().all(|value| value.is_ascii_hexdigit()) {
            sums.insert(base.to_owned(), hash.to_ascii_lowercase());
        }
    }
    sums
}

fn allowed_asset_url(url: &str) -> bool {
    url.starts_with(&format!(
        "https://github.com/{REPOSITORY}/releases/download/"
    ))
}

async fn download(
    client: &reqwest::Client,
    url: &str,
    limit: u64,
    name: &str,
) -> Result<Vec<u8>, String> {
    let response = client
        .get(url)
        .send()
        .await
        .map_err(|error| format!("download {name}: {error}"))?;
    if !response.status().is_success() {
        return Err(format!(
            "download {name} returned HTTP {}",
            response.status().as_u16()
        ));
    }
    if let Some(length) = response.content_length()
        && length > limit
    {
        return Err(format!("download {name} is larger than {} bytes", limit));
    }
    let bytes = response
        .bytes()
        .await
        .map_err(|error| format!("download {name}: {error}"))?;
    if bytes.len() as u64 > limit {
        return Err(format!("download {name} is larger than {} bytes", limit));
    }
    Ok(bytes.to_vec())
}

fn apply_staged(
    staged_bin: &Path,
    target_dir: &Path,
    names: &[&str],
) -> Result<Vec<String>, String> {
    let suffix = format!(".lotus-update-{}", random_hex(6));
    let mut prepared: Vec<(PathBuf, PathBuf)> = Vec::new();
    for name in names {
        let source = staged_bin.join(name);
        let target = target_dir.join(name);
        let temp = target_dir.join(format!("{name}{suffix}"));
        let copy_result = (|| -> Result<(), String> {
            let bytes =
                fs::read(&source).map_err(|error| format!("read {}: {error}", source.display()))?;
            let mut file = fs::File::create(&temp)
                .map_err(|error| format!("create {}: {error}", temp.display()))?;
            file.write_all(&bytes)
                .map_err(|error| format!("write {}: {error}", temp.display()))?;
            file.sync_all()
                .map_err(|error| format!("sync {}: {error}", temp.display()))?;
            set_binary_mode(&temp)
        })();
        if let Err(error) = copy_result {
            let _ = fs::remove_file(&temp);
            for (cleanup, _) in &prepared {
                let _ = fs::remove_file(cleanup);
            }
            return Err(error);
        }
        prepared.push((temp, target));
    }
    let mut installed = Vec::new();
    for (index, (temp, target)) in prepared.iter().enumerate() {
        if let Err(error) = fs::rename(temp, target) {
            for (cleanup, _) in &prepared[index..] {
                let _ = fs::remove_file(cleanup);
            }
            return Err(format!("replace {}: {error}", target.display()));
        }
        if let Some(name) = target.file_name() {
            installed.push(name.to_string_lossy().into_owned());
        }
    }
    Ok(installed)
}

fn directory_writable(path: &Path) -> bool {
    let probe = path.join(format!(".lotus-update-probe-{}", random_hex(6)));
    match fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&probe)
    {
        Ok(_) => {
            let _ = fs::remove_file(probe);
            true
        }
        Err(_) => false,
    }
}

fn safe_version(version: &str) -> bool {
    !version.is_empty()
        && version.len() <= 32
        && !version.contains("..")
        && version
            .chars()
            .all(|value| value.is_ascii_alphanumeric() || matches!(value, '.' | '-' | '_'))
}

fn write_private_file(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let temp = path.with_extension("tmp");
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(&temp)
        .map_err(|error| format!("write {}: {error}", temp.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|error| format!("permissions {}: {error}", temp.display()))?;
    }
    file.write_all(bytes)
        .map_err(|error| format!("write {}: {error}", temp.display()))?;
    file.sync_all()
        .map_err(|error| format!("sync {}: {error}", temp.display()))?;
    fs::rename(&temp, path).map_err(|error| format!("replace {}: {error}", path.display()))
}

fn set_dir_mode(path: &Path) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))
            .map_err(|error| format!("permissions {}: {error}", path.display()))?;
    }
    let _ = path;
    Ok(())
}

fn set_binary_mode(path: &Path) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o755))
            .map_err(|error| format!("permissions {}: {error}", path.display()))?;
    }
    let _ = path;
    Ok(())
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    digest.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn random_hex(bytes: usize) -> String {
    let mut value = vec![0u8; bytes];
    let _ = getrandom::fill(&mut value);
    value.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn now_rfc3339() -> String {
    OffsetDateTime::now_utc()
        .format(&Rfc3339)
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions_compare_with_prefixes_and_prereleases() {
        assert!(version_is_newer("0.34.0", "0.33.1"));
        assert!(version_is_newer("v0.34.0", "0.33.1"));
        assert!(version_is_newer("0.34.0", "0.34.0-rc.1"));
        assert!(!version_is_newer("0.34.0-rc.1", "0.34.0"));
        assert!(!version_is_newer("0.33.1", "0.33.1"));
        assert!(!version_is_newer("0.33.0", "0.33.1"));
        assert!(!version_is_newer("garbage", "0.33.1"));
    }

    #[test]
    fn cargo_workspace_version_is_parsed() {
        let text = "[package]\nname = \"x\"\nversion = \"9.9.9\"\n\n[workspace.package]\nversion = \"0.34.0\"\n";
        assert_eq!(parse_cargo_version(text).expect("version"), "0.34.0");
        assert!(parse_cargo_version("[package]\nname = \"x\"").is_err());
    }

    #[test]
    fn release_json_and_signed_assets_are_recognized() {
        let mut assets = vec![
            serde_json::json!({"name": "SHA256SUMS", "browser_download_url": "https://github.com/HartlessHero/L.O.T.U.S/releases/download/v0.34.0/SHA256SUMS", "size": 100}),
            serde_json::json!({"name": "release.pub", "browser_download_url": "https://github.com/HartlessHero/L.O.T.U.S/releases/download/v0.34.0/release.pub", "size": 64}),
        ];
        for name in REQUIRED_BINARIES {
            assets.push(serde_json::json!({
                "name": name,
                "browser_download_url": format!("https://github.com/HartlessHero/L.O.T.U.S/releases/download/v0.34.0/{name}"),
                "size": 10
            }));
            assets.push(serde_json::json!({
                "name": format!("{name}.sig"),
                "browser_download_url": format!("https://github.com/HartlessHero/L.O.T.U.S/releases/download/v0.34.0/{name}.sig"),
                "size": 10
            }));
        }
        let body = serde_json::json!({
            "tag_name": "v0.34.0",
            "html_url": "https://github.com/HartlessHero/L.O.T.U.S/releases/tag/v0.34.0",
            "name": "L.O.T.U.S 0.34.0",
            "body": "Notes",
            "published_at": "2026-12-27T00:00:00Z",
            "assets": assets,
        });
        let candidate = parse_release(body.to_string().as_bytes()).expect("release");
        assert_eq!(candidate.version, "0.34.0");
        assert!(has_signed_assets(&candidate.assets));
        let mut missing = candidate.assets.clone();
        missing.retain(|asset| asset.name != "lotusd.sig");
        assert!(!has_signed_assets(&missing));
    }

    #[test]
    fn checksum_file_accepts_bin_prefixes() {
        let hash = "a".repeat(64);
        let sums = parse_sha256sums(&format!("{hash}  bin/lotus\n"));
        assert_eq!(sums.get("lotus").map(String::as_str), Some(hash.as_str()));
    }

    #[test]
    fn settings_round_trip() {
        let dir = tempfile::tempdir().expect("tempdir");
        assert!(!load_settings(dir.path()).enabled);
        save_settings(dir.path(), &UpdateSettings { enabled: true }).expect("save");
        assert!(load_settings(dir.path()).enabled);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(dir.path().join(UPDATE_FILE))
                .expect("meta")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }
    }

    #[test]
    fn signatures_and_checksums_are_verified() {
        use slh_dsa::SigningKey;
        use slh_dsa::signature::{Keypair, Signer};

        let signing = SigningKey::<Sha2_128s>::new(&mut rand::rng());
        let verifying = signing.verifying_key();
        let message = b"binary bytes";
        let signature = signing.sign(message);
        let signature_bytes = signature.to_vec();
        let hash = sha256_hex(message);
        let sums = HashMap::from([("lotus".to_owned(), hash)]);
        verify_binary(&verifying, "lotus", message, &signature_bytes, &sums).expect("valid");
        let mut wrong_hash = sums.clone();
        wrong_hash.insert("lotus".to_owned(), "0".repeat(64));
        assert!(
            verify_binary(&verifying, "lotus", message, &signature_bytes, &wrong_hash).is_err()
        );
        assert!(
            verify_binary(&verifying, "lotus", b"other bytes", &signature_bytes, &sums).is_err()
        );
    }

    #[test]
    fn staged_binaries_replace_existing_files_atomically() {
        use std::os::unix::fs::PermissionsExt;

        let root = tempfile::tempdir().expect("tempdir");
        let staged = root.path().join("staged");
        let target = root.path().join("target");
        fs::create_dir_all(&staged).expect("staged");
        fs::create_dir_all(&target).expect("target");
        fs::write(staged.join("lotusd"), b"new daemon").expect("staged binary");
        fs::write(target.join("lotusd"), b"old daemon").expect("old binary");
        let installed = apply_staged(&staged, &target, &["lotusd"]).expect("apply");
        assert_eq!(installed, vec!["lotusd".to_owned()]);
        assert_eq!(
            fs::read(target.join("lotusd")).expect("read"),
            b"new daemon"
        );
        let mode = fs::metadata(target.join("lotusd"))
            .expect("meta")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o755);
    }
}
