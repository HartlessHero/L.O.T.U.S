//! Upload a local backup bundle to the configured remote destination.
//!
//! A backup bundle is a directory, not a single file: it contains the SQLite
//! snapshot, audit segments, checkpoints and the signed manifest. The pure-Rust
//! clients below copy that tree directly, because the daemon runs unprivileged
//! inside an LXC and cannot mount NFS or SMB shares.

use std::path::{Path, PathBuf};

use lotus_core::{BackupConfig, BackupDestinationKind};

pub async fn upload(config: &BackupConfig, bundle: &Path) -> Result<String, String> {
    let destination = &config.destination;
    match destination.kind {
        BackupDestinationKind::Local => Ok(bundle.display().to_string()),
        BackupDestinationKind::Nfs => upload_nfs(config, bundle).await,
        BackupDestinationKind::Smb => upload_smb(config, bundle).await,
    }
}

fn bundle_name(bundle: &Path) -> Result<String, String> {
    bundle
        .file_name()
        .and_then(|name| name.to_str())
        .map(str::to_owned)
        .ok_or_else(|| "backup has no name".to_owned())
}

fn folder(config: &BackupConfig) -> String {
    let folder = config.destination.folder.trim().trim_matches('/');
    if folder.is_empty() {
        "lotus-bearer".to_owned()
    } else {
        folder.to_owned()
    }
}

fn remote_path(folder: &str, name: &str) -> Result<String, String> {
    if folder.split('/').any(|part| part == "..") || name.contains('/') {
        return Err("invalid backup folder".to_owned());
    }
    Ok(format!("{folder}/{name}"))
}

/// Every regular file below the bundle, as `(local path, slash-separated
/// relative path)`.
fn bundle_files(root: &Path) -> Result<Vec<(PathBuf, String)>, String> {
    let mut files = Vec::new();
    collect(root, root, &mut files)?;
    if files.is_empty() {
        return Err("backup bundle is empty".to_owned());
    }
    Ok(files)
}

fn collect(root: &Path, current: &Path, files: &mut Vec<(PathBuf, String)>) -> Result<(), String> {
    let entries = std::fs::read_dir(current)
        .map_err(|error| format!("read {}: {error}", current.display()))?;
    for entry in entries.flatten() {
        let path = entry.path();
        let metadata = entry
            .metadata()
            .map_err(|error| format!("metadata {}: {error}", path.display()))?;
        if metadata.is_dir() {
            collect(root, &path, files)?;
        } else if metadata.is_file() {
            let relative = path
                .strip_prefix(root)
                .map_err(|_| "backup path escaped its bundle".to_owned())?
                .to_string_lossy()
                .replace('\\', "/");
            files.push((path, relative));
        }
    }
    Ok(())
}

/// Directory names from the root down to (but not including) the file name.
fn create_parents(root: &str, relative: &str) -> Vec<String> {
    let mut parents = vec![root.to_owned()];
    let mut current = root.to_owned();
    let mut parts = relative.split('/').peekable();
    while let Some(part) = parts.next() {
        if parts.peek().is_none() {
            break;
        }
        current.push('/');
        current.push_str(part);
        parents.push(current.clone());
    }
    parents
}

fn root_prefixes(root: &str) -> Vec<String> {
    let mut prefixes = Vec::new();
    let mut current = String::new();
    for part in root.split('/').filter(|part| !part.is_empty()) {
        if !current.is_empty() {
            current.push('/');
        }
        current.push_str(part);
        prefixes.push(current.clone());
    }
    prefixes
}

async fn upload_nfs(config: &BackupConfig, bundle: &Path) -> Result<String, String> {
    let destination = &config.destination;
    if destination.server.trim().is_empty() || destination.export.trim().is_empty() {
        return Err("NFS server and export are required".to_owned());
    }
    let target = format!(
        "{}:{}",
        destination.server.trim(),
        destination.export.trim().trim_end_matches('/')
    );
    let root = remote_path(&folder(config), &bundle_name(bundle)?)?;
    let files = bundle_files(bundle)?;
    let label = format!("nfs://{target}/{root}");
    tokio::task::spawn_blocking(move || {
        let mut client = nfs::v3::blocking::Client::connect(&target)
            .map_err(|error| format!("NFS connect: {error}"))?;
        client
            .create_dir_all(&root, 0o755)
            .map_err(|error| format!("NFS folder: {error}"))?;
        for (path, relative) in files {
            for parent in create_parents(&root, &relative) {
                let _ = client.create_dir_all(&parent, 0o755);
            }
            let bytes = std::fs::read(&path)
                .map_err(|error| format!("read {}: {error}", path.display()))?;
            client
                .write_atomic(&format!("{root}/{relative}"), &bytes)
                .map_err(|error| format!("NFS write {relative}: {error}"))?;
        }
        client
            .unmount()
            .map_err(|error| format!("NFS unmount: {error}"))?;
        Ok::<(), String>(())
    })
    .await
    .map_err(|error| format!("NFS task: {error}"))??;
    Ok(label)
}

async fn upload_smb(config: &BackupConfig, bundle: &Path) -> Result<String, String> {
    let destination = &config.destination;
    if destination.server.trim().is_empty() || destination.share.trim().is_empty() {
        return Err("SMB server and share are required".to_owned());
    }
    let address = if destination.server.contains(':') {
        destination.server.trim().to_owned()
    } else {
        format!("{}:445", destination.server.trim())
    };
    let user = if destination.domain.trim().is_empty() {
        destination.username.clone()
    } else {
        format!("{}\\{}", destination.domain.trim(), destination.username)
    };
    let mut client = smb2::connect(&address, &user, &destination.password)
        .await
        .map_err(|error| format!("SMB connect: {error}"))?;
    let tree = client
        .connect_share(destination.share.trim())
        .await
        .map_err(|error| format!("SMB share: {error}"))?;
    let root = remote_path(&folder(config), &bundle_name(bundle)?)?;
    for parent in root_prefixes(&root) {
        let _ = client.create_directory(&tree, &parent).await;
    }
    let files = bundle_files(bundle)?;
    for (path, relative) in files {
        for parent in create_parents(&root, &relative) {
            let _ = client.create_directory(&tree, &parent).await;
        }
        let bytes =
            std::fs::read(&path).map_err(|error| format!("read {}: {error}", path.display()))?;
        let mut writer = client
            .create_file_writer(&tree, &format!("{root}/{relative}"))
            .await
            .map_err(|error| format!("SMB open {relative}: {error}"))?;
        for chunk in bytes.chunks(1024 * 1024) {
            writer
                .write_chunk(chunk)
                .await
                .map_err(|error| format!("SMB write {relative}: {error}"))?;
        }
        writer
            .finish()
            .await
            .map_err(|error| format!("SMB finish {relative}: {error}"))?;
    }
    Ok(format!("smb://{}/{}", destination.server.trim(), root))
}

/// Recursively total a backup bundle for the local list.
pub fn bundle_size(path: &Path) -> u64 {
    let Ok(metadata) = std::fs::metadata(path) else {
        return 0;
    };
    if metadata.is_file() {
        return metadata.len();
    }
    let Ok(entries) = std::fs::read_dir(path) else {
        return 0;
    };
    entries
        .flatten()
        .map(|entry| bundle_size(&entry.path()))
        .sum()
}

/// Current filesystem usage for the disk that holds the vault.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DiskUsage {
    pub total_bytes: u64,
    pub free_bytes: u64,
    pub used_percent: u8,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PruneResult {
    pub deleted: usize,
    pub bytes: u64,
    pub usage_percent: Option<u8>,
}

pub fn disk_usage(path: &Path) -> Option<DiskUsage> {
    let stat = nix::sys::statvfs::statvfs(path).ok()?;
    let fragment = if stat.fragment_size() == 0 {
        stat.block_size()
    } else {
        stat.fragment_size()
    } as u64;
    let total = (stat.blocks() as u64).saturating_mul(fragment);
    let free = (stat.blocks_free() as u64).saturating_mul(fragment);
    if total == 0 {
        return None;
    }
    let used = total.saturating_sub(free);
    let used_percent = ((used.saturating_mul(100) + total / 2) / total) as u8;
    Some(DiskUsage {
        total_bytes: total,
        free_bytes: free,
        used_percent,
    })
}

fn local_bundles(dir: &Path) -> Vec<PathBuf> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut bundles: Vec<PathBuf> = entries
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| {
            path.is_dir()
                && path
                    .extension()
                    .and_then(|value| value.to_str())
                    .is_some_and(|value| value == "lotus")
        })
        .collect();
    bundles.sort_by(|left, right| right.file_name().cmp(&left.file_name()));
    bundles
}

/// Delete the oldest local bundles while the filesystem is at or above the
/// configured threshold. The newest bundle is always retained.
pub fn prune_local_backups(dir: &Path, config: &lotus_core::BackupPruneConfig) -> PruneResult {
    if !config.enabled {
        return PruneResult::default();
    }
    let mut bundles = local_bundles(dir);
    let mut result = PruneResult {
        usage_percent: disk_usage(dir).map(|usage| usage.used_percent),
        ..PruneResult::default()
    };
    if bundles.len() <= 1 {
        return result;
    }
    for path in bundles.iter().skip(1).rev() {
        let Some(usage) = disk_usage(dir) else {
            break;
        };
        if usage.used_percent < config.prune_at_percent {
            break;
        }
        let bytes = bundle_size(path);
        if std::fs::remove_dir_all(path).is_ok() {
            result.deleted += 1;
            result.bytes = result.bytes.saturating_add(bytes);
        }
    }
    result.usage_percent = disk_usage(dir).map(|usage| usage.used_percent);
    bundles.clear();
    result
}

/// Resolve the local backup directory. Kept here so the daemon and scheduler
/// use one definition.
pub fn local_backup_dir(data_dir: &Path) -> PathBuf {
    data_dir.join("backups")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_bundles_prune_oldest_and_keep_newest() {
        let dir = tempfile::tempdir().expect("tempdir");
        for name in [
            "20260101T000000Z-aaa.lotus",
            "20260102T000000Z-bbb.lotus",
            "20260103T000000Z-ccc.lotus",
        ] {
            let bundle = dir.path().join(name);
            std::fs::create_dir_all(&bundle).expect("bundle");
            std::fs::write(bundle.join("vault.db"), b"db").expect("db");
        }
        let config = lotus_core::BackupPruneConfig {
            enabled: true,
            prune_at_percent: 0,
        };
        let result = prune_local_backups(dir.path(), &config);
        assert_eq!(result.deleted, 2);
        assert!(dir.path().join("20260103T000000Z-ccc.lotus").exists());
        assert!(!dir.path().join("20260101T000000Z-aaa.lotus").exists());
        assert!(!dir.path().join("20260102T000000Z-bbb.lotus").exists());
    }

    #[test]
    fn disabled_prune_keeps_all_local_bundles() {
        let dir = tempfile::tempdir().expect("tempdir");
        for name in ["20260101T000000Z-aaa.lotus", "20260102T000000Z-bbb.lotus"] {
            std::fs::create_dir_all(dir.path().join(name)).expect("bundle");
        }
        let config = lotus_core::BackupPruneConfig {
            enabled: false,
            prune_at_percent: 0,
        };
        assert_eq!(prune_local_backups(dir.path(), &config).deleted, 0);
        assert_eq!(std::fs::read_dir(dir.path()).expect("dir").count(), 2);
    }

    #[test]
    fn bundle_tree_uses_relative_slash_paths() {
        let dir = tempfile::tempdir().expect("tempdir");
        let bundle = dir.path().join("bundle.lotus");
        std::fs::create_dir_all(bundle.join("audit").join("segments")).expect("dirs");
        std::fs::write(bundle.join("vault.db"), b"db").expect("db");
        std::fs::write(
            bundle.join("audit").join("segments").join("0001.jsonl"),
            b"log",
        )
        .expect("log");
        let files = bundle_files(&bundle).expect("files");
        let mut names: Vec<_> = files.into_iter().map(|(_, relative)| relative).collect();
        names.sort();
        assert_eq!(names, ["audit/segments/0001.jsonl", "vault.db"]);
    }

    #[test]
    fn root_prefixes_include_each_parent() {
        assert_eq!(
            root_prefixes("lotus-bearer/bundle.lotus"),
            ["lotus-bearer", "lotus-bearer/bundle.lotus"]
        );
        assert!(
            create_parents("lotus-bearer/bundle.lotus", "audit/segments/0001.jsonl")
                .contains(&"lotus-bearer/bundle.lotus/audit/segments".to_owned())
        );
    }
}
