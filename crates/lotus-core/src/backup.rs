//! Signed backup bundles and offline restore.
//!
//! A bundle is a SQLite snapshot plus the audit segments, checkpoints and
//! public key. `manifest.json` carries the vault id and audit head and is
//! signed with the vault's audit key. Restore verifies the manifest, verifies
//! the audit bundle offline, and refuses a backup whose audit head would move
//! the local state backwards.

use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

use crate::agent::verify as verify_signature;
use crate::audit::{
    AuditError, AuditKey, AuditLog, canonical_json, verify_bundle, verify_bundle_with_key,
};
use crate::store::{Store, StoreError};

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackupDestinationKind {
    #[default]
    Local,
    Nfs,
    Smb,
}

impl BackupDestinationKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::Nfs => "nfs",
            Self::Smb => "smb",
        }
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupDestination {
    #[serde(default)]
    pub kind: BackupDestinationKind,
    #[serde(default)]
    pub server: String,
    /// NFS export path, for example `/volume1/backups`.
    #[serde(default)]
    pub export: String,
    #[serde(default)]
    pub share: String,
    /// Folder below the share. Defaults to `lotus-bearer`.
    #[serde(default)]
    pub folder: String,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub password: String,
    #[serde(default)]
    pub domain: String,
}

impl Default for BackupDestination {
    fn default() -> Self {
        Self {
            kind: BackupDestinationKind::Local,
            server: String::new(),
            export: String::new(),
            share: String::new(),
            folder: "lotus-bearer".to_owned(),
            username: String::new(),
            password: String::new(),
            domain: String::new(),
        }
    }
}

impl std::fmt::Debug for BackupDestination {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BackupDestination")
            .field("kind", &self.kind)
            .field("server", &self.server)
            .field("export", &self.export)
            .field("share", &self.share)
            .field("folder", &self.folder)
            .field("username", &self.username)
            .field("password", &"<redacted>")
            .field("domain", &self.domain)
            .finish()
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackupFrequency {
    #[default]
    Off,
    Daily,
    Weekly,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupSchedule {
    #[serde(default)]
    pub frequency: BackupFrequency,
    /// `HH:MM` in `timezone`.
    #[serde(default = "default_backup_time")]
    pub time: String,
    /// Monday-first weekday, 1..7.
    #[serde(default = "default_backup_weekday")]
    pub weekday: u8,
    #[serde(default = "default_backup_timezone")]
    pub timezone: String,
}

fn default_backup_time() -> String {
    "02:00".to_owned()
}

fn default_backup_weekday() -> u8 {
    1
}

fn default_backup_timezone() -> String {
    "America/Chicago".to_owned()
}

impl Default for BackupSchedule {
    fn default() -> Self {
        Self {
            frequency: BackupFrequency::Off,
            time: default_backup_time(),
            weekday: default_backup_weekday(),
            timezone: default_backup_timezone(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupPruneConfig {
    #[serde(default = "default_prune_enabled")]
    pub enabled: bool,
    #[serde(default = "default_prune_at")]
    pub prune_at_percent: u8,
}

fn default_prune_enabled() -> bool {
    true
}

fn default_prune_at() -> u8 {
    80
}

impl Default for BackupPruneConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            prune_at_percent: 80,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct BackupConfig {
    #[serde(default)]
    pub destination: BackupDestination,
    #[serde(default)]
    pub schedule: BackupSchedule,
    #[serde(default)]
    pub prune: BackupPruneConfig,
}

/// Last scheduled or manual backup attempt, shown in the Backups tab.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct BackupStatus {
    #[serde(default)]
    pub last_run: Option<String>,
    #[serde(default)]
    pub last_ok: bool,
    #[serde(default)]
    pub message: String,
}

#[derive(Debug, thiserror::Error)]
pub enum BackupError {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),

    #[error("json: {0}")]
    Json(#[from] serde_json::Error),

    #[error("store: {0}")]
    Store(#[from] StoreError),

    #[error("sqlite: {0}")]
    Sqlite(#[from] rusqlite::Error),

    #[error("audit: {0}")]
    Audit(#[from] AuditError),

    #[error("invalid backup: {0}")]
    Invalid(&'static str),

    #[error("backup signature is invalid")]
    Signature,

    #[error("restore would move the audit head backwards")]
    Rollback,

    #[error("backup belongs to a different vault")]
    VaultMismatch,

    #[error("the daemon appears to be running; stop it before restoring")]
    DaemonRunning,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupManifest {
    pub v: u8,
    pub format: String,
    pub vault_id: String,
    pub created_at: String,
    pub audit_head_seq: Option<u64>,
    pub audit_head_hash: String,
    pub audit_public_key: String,
}

pub fn create_bundle(
    store: &Store,
    audit: &mut AuditLog,
    dest: &Path,
    audit_key: &AuditKey,
) -> Result<BackupManifest, BackupError> {
    if dest.exists() {
        return Err(BackupError::Invalid("backup destination exists"));
    }
    audit.close()?;
    let audit_head = audit.head();
    let audit_dir = audit.dir().to_path_buf();
    fs::create_dir_all(dest)?;
    store.backup_to(dest.join("vault.db"))?;
    copy_audit(&audit_dir, &dest.join("audit"))?;
    let audit = dest.join("audit");
    let audit_manifest = serde_json::json!({
        "v": 1,
        "format": "lotus-audit-bundle",
        "head_seq": audit_head.0,
        "head_hash": audit_head.1,
        "segments": file_names(&audit.join("segments"))?,
        "checkpoints": file_names(&audit.join("checkpoints"))?,
    });
    write_json(&audit.join("manifest.json"), &audit_manifest)?;

    let manifest = BackupManifest {
        v: 1,
        format: "lotus-bearer-backup-v1".into(),
        vault_id: store.vault_id()?,
        created_at: now_rfc3339()?,
        audit_head_seq: audit_head.0,
        audit_head_hash: audit_head.1,
        audit_public_key: audit_key.verifying_key_hex(),
    };
    let value = serde_json::to_value(&manifest)?;
    let signature = audit_key.sign(&canonical_json(&value))?;
    write_json(&dest.join("manifest.json"), &manifest)?;
    fs::write(dest.join("manifest.sig"), hex::encode(signature))?;
    Ok(manifest)
}

/// Verify a backup bundle using legacy plaintext audit segments.
pub fn verify_backup(bundle: &Path) -> Result<BackupManifest, BackupError> {
    verify_backup_inner(bundle, None)
}

/// Verify a backup bundle and decrypt its encrypted audit segments with the
/// audit key derived from the bundle's vault.
pub fn verify_backup_with_key(
    bundle: &Path,
    audit_key: &AuditKey,
) -> Result<BackupManifest, BackupError> {
    verify_backup_inner(bundle, Some(audit_key))
}

fn verify_backup_inner(
    bundle: &Path,
    audit_key: Option<&AuditKey>,
) -> Result<BackupManifest, BackupError> {
    let manifest: BackupManifest =
        serde_json::from_slice(&fs::read(bundle.join("manifest.json"))?)?;
    if manifest.v != 1 || manifest.format != "lotus-bearer-backup-v1" {
        return Err(BackupError::Invalid("unsupported backup manifest"));
    }
    let signature = fs::read_to_string(bundle.join("manifest.sig"))?;
    if !verify_signature(&manifest.audit_public_key, &manifest, signature.trim()) {
        return Err(BackupError::Signature);
    }

    let audit_dir = bundle.join("audit");
    let report = match audit_key {
        Some(key) => verify_bundle_with_key(&audit_dir, key)?,
        None => verify_bundle(&audit_dir)?,
    };
    if !report.ok {
        return Err(BackupError::Invalid("audit bundle failed verification"));
    }
    let audit_manifest: serde_json::Value =
        serde_json::from_slice(&fs::read(bundle.join("audit/manifest.json"))?)?;
    let audit_public: serde_json::Value =
        serde_json::from_slice(&fs::read(bundle.join("audit/pubkey.json"))?)?;
    if audit_public
        .get("public_key")
        .and_then(|value| value.as_str())
        != Some(manifest.audit_public_key.as_str())
    {
        return Err(BackupError::Invalid(
            "audit public key does not match the manifest",
        ));
    }
    let head_seq = audit_manifest
        .get("head_seq")
        .and_then(|value| value.as_u64());
    let head_hash = audit_manifest
        .get("head_hash")
        .and_then(|value| value.as_str())
        .unwrap_or_default();
    if head_seq != manifest.audit_head_seq || head_hash != manifest.audit_head_hash {
        return Err(BackupError::Invalid("backup and audit heads disagree"));
    }
    Ok(manifest)
}

/// Restore a verified legacy plaintext bundle into `data_dir`. The daemon must
/// be stopped; an existing `agent.sock` is a hard stop. The audit head and
/// vault id are compared before anything is copied.
pub fn restore_bundle(
    bundle: &Path,
    data_dir: &Path,
    allow_rollback: bool,
) -> Result<BackupManifest, BackupError> {
    restore_bundle_inner(bundle, data_dir, allow_rollback, None)
}

/// Restore a verified bundle whose audit segments are encrypted.
pub fn restore_bundle_with_key(
    bundle: &Path,
    data_dir: &Path,
    allow_rollback: bool,
    audit_key: &AuditKey,
) -> Result<BackupManifest, BackupError> {
    restore_bundle_inner(bundle, data_dir, allow_rollback, Some(audit_key))
}

/// A socket file can outlive a stopped daemon; only a successful connect means a process is still
/// serving this data directory. Permission errors fail closed.
fn daemon_is_listening(data_dir: &Path) -> bool {
    let socket = data_dir.join("agent.sock");
    if !socket.exists() {
        return false;
    }
    match std::os::unix::net::UnixStream::connect(&socket) {
        Ok(_) => true,
        Err(error) => !matches!(
            error.kind(),
            std::io::ErrorKind::ConnectionRefused | std::io::ErrorKind::NotFound
        ),
    }
}

fn restore_bundle_inner(
    bundle: &Path,
    data_dir: &Path,
    allow_rollback: bool,
    audit_key: Option<&AuditKey>,
) -> Result<BackupManifest, BackupError> {
    let manifest = verify_backup_inner(bundle, audit_key)?;
    if daemon_is_listening(data_dir) {
        return Err(BackupError::DaemonRunning);
    }

    if let Some(current_vault) = current_vault_id(data_dir)?
        && current_vault != manifest.vault_id
    {
        return Err(BackupError::VaultMismatch);
    }
    let current = current_audit_head(data_dir)?;
    if !allow_rollback && let Some(current_seq) = current.0 {
        match manifest.audit_head_seq {
            Some(backup_seq) if backup_seq > current_seq => {}
            Some(backup_seq) if backup_seq == current_seq => {
                if manifest.audit_head_hash != current.1 {
                    return Err(BackupError::Rollback);
                }
            }
            _ => return Err(BackupError::Rollback),
        }
    }

    let staging = data_dir.with_extension(format!("restore-{}", std::process::id()));
    if staging.exists() {
        fs::remove_dir_all(&staging)?;
    }
    fs::create_dir_all(&staging)?;
    fs::copy(bundle.join("vault.db"), staging.join("vault.db"))?;
    copy_audit(&bundle.join("audit"), &staging.join("audit"))?;

    fs::create_dir_all(data_dir)?;
    for suffix in ["-wal", "-shm"] {
        let _ = fs::remove_file(data_dir.join(format!("vault.db{suffix}")));
    }
    let target_db = data_dir.join("vault.db");
    if target_db.exists() {
        fs::remove_file(&target_db)?;
    }
    fs::rename(staging.join("vault.db"), &target_db)?;
    let target_audit = data_dir.join("audit");
    if target_audit.exists() {
        fs::remove_dir_all(&target_audit)?;
    }
    fs::rename(staging.join("audit"), &target_audit)?;
    let _ = fs::remove_dir_all(&staging);
    Ok(manifest)
}

fn copy_audit(source: &Path, dest: &Path) -> Result<(), BackupError> {
    fs::create_dir_all(dest.join("segments"))?;
    fs::create_dir_all(dest.join("checkpoints"))?;
    for directory in ["segments", "checkpoints"] {
        let from = source.join(directory);
        if !from.exists() {
            continue;
        }
        for entry in fs::read_dir(from)? {
            let entry = entry?;
            if entry.file_type()?.is_file() {
                fs::copy(entry.path(), dest.join(directory).join(entry.file_name()))?;
            }
        }
    }
    let public_key = source.join("pubkey.json");
    if public_key.exists() {
        fs::copy(public_key, dest.join("pubkey.json"))?;
    }
    Ok(())
}

fn file_names(dir: &Path) -> Result<Vec<String>, BackupError> {
    if !dir.exists() {
        return Ok(Vec::new());
    }
    let mut names = Vec::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        if entry.file_type()?.is_file() {
            names.push(entry.file_name().to_string_lossy().into_owned());
        }
    }
    names.sort();
    Ok(names)
}

fn write_json(path: &Path, value: &impl Serialize) -> Result<(), BackupError> {
    let bytes = serde_json::to_vec(value)?;
    fs::write(path, bytes)?;
    Ok(())
}

fn now_rfc3339() -> Result<String, BackupError> {
    OffsetDateTime::now_utc()
        .replace_nanosecond(0)
        .ok()
        .and_then(|time| time.format(&Rfc3339).ok())
        .ok_or(BackupError::Invalid("clock"))
}

/// The last event in the newest local audit segment, if one exists.
pub fn current_audit_head(data_dir: &Path) -> Result<(Option<u64>, String), BackupError> {
    let dir = data_dir.join("audit/segments");
    if !dir.exists() {
        return Ok((None, "0".repeat(64)));
    }
    let mut paths: Vec<PathBuf> = fs::read_dir(dir)?
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| path.extension().and_then(|value| value.to_str()) == Some("jsonl"))
        .collect();
    paths.sort();
    let Some(path) = paths.last() else {
        return Ok((None, "0".repeat(64)));
    };
    let contents = fs::read_to_string(path)?;
    let Some(line) = contents.lines().rev().find(|line| !line.trim().is_empty()) else {
        return Ok((None, "0".repeat(64)));
    };
    let value: serde_json::Value = serde_json::from_str(line)?;
    Ok((
        value.get("seq").and_then(|value| value.as_u64()),
        value
            .get("hash")
            .and_then(|value| value.as_str())
            .unwrap_or_default()
            .to_owned(),
    ))
}

fn current_vault_id(data_dir: &Path) -> Result<Option<String>, BackupError> {
    let path = data_dir.join("vault.db");
    if !path.exists() {
        return Ok(None);
    }
    let conn =
        rusqlite::Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let value: Option<Vec<u8>> = conn
        .query_row("SELECT value FROM meta WHERE key = 'vault_id'", [], |row| {
            row.get(0)
        })
        .optional()?;
    Ok(value.and_then(|bytes| String::from_utf8(bytes).ok()))
}

use rusqlite::OptionalExtension;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::KdfParams;
    use crate::audit::{ActorType, AuditLog, Decision, EventInput};
    use crate::store::{ItemPayload, ItemType};

    fn event(action: &str) -> EventInput {
        EventInput::new(
            ActorType::System,
            "test",
            action,
            Decision::Allow,
            format!("req:{}", rand_suffix()),
        )
    }

    fn rand_suffix() -> u64 {
        let mut bytes = [0u8; 8];
        getrandom::fill(&mut bytes).expect("random");
        u64::from_be_bytes(bytes)
    }

    #[test]
    fn backup_and_restore_round_trip() {
        let dir = tempfile::tempdir().expect("tempdir");
        let data = dir.path().join("data");
        fs::create_dir_all(&data).expect("data");
        let mut store = Store::open(data.join("vault.db")).expect("store");
        let vault = store
            .initialize_with_recovery(b"passphrase", KdfParams::new(256, 2, 1).unwrap())
            .expect("init")
            .0;
        let audit_key = store.audit_key(&vault).expect("audit key");
        let mut audit = AuditLog::create(data.join("audit"), audit_key).expect("audit");
        audit.append(event("item.create")).expect("event");
        let signing_key = store.audit_key(&vault).expect("signing key");
        let item = ItemPayload {
            name: "Backup item".into(),
            username: None,
            url: None,
            notes: None,
            secret: b"backup-secret".to_vec(),
            public_key: None,
            header: None,
            prefix: None,
            canary: false,
            fields: std::collections::BTreeMap::new(),
        };
        store
            .insert_item(&vault, ItemType::Password, &item)
            .expect("insert");

        let bundle = dir.path().join("bundle");
        create_bundle(&store, &mut audit, &bundle, &signing_key).expect("backup");
        assert_eq!(
            verify_backup_with_key(&bundle, &signing_key)
                .expect("verify")
                .vault_id,
            store.vault_id().unwrap()
        );

        let restored = dir.path().join("restored");
        restore_bundle_with_key(&bundle, &restored, false, &signing_key).expect("restore");
        let restored_store = Store::open(restored.join("vault.db")).expect("open restored");
        let restored_vault = restored_store
            .unlock(b"passphrase")
            .expect("unlock restored");
        assert_eq!(
            restored_store.vault_id().unwrap(),
            store.vault_id().unwrap()
        );
        assert_eq!(restored_store.count().unwrap(), 1);
        let restored_items = restored_store.list_items().unwrap();
        let restored_item = restored_store
            .get_item(&restored_vault, &restored_items[0].id)
            .expect("read restored item");
        assert_eq!(restored_item.payload.name, "Backup item");
        drop(restored_vault);
    }

    #[test]
    fn restore_refuses_an_older_audit_head() {
        let dir = tempfile::tempdir().expect("tempdir");
        let data = dir.path().join("data");
        fs::create_dir_all(&data).expect("data");
        let mut store = Store::open(data.join("vault.db")).expect("store");
        let vault = store
            .initialize_with_recovery(b"passphrase", KdfParams::new(256, 2, 1).unwrap())
            .expect("init")
            .0;
        let audit_key = store.audit_key(&vault).expect("audit key");
        let mut audit = AuditLog::create(data.join("audit"), audit_key).expect("audit");
        audit.append(event("item.create")).expect("event");
        let bundle = dir.path().join("bundle");
        let signing_key = store.audit_key(&vault).expect("signing key");
        create_bundle(&store, &mut audit, &bundle, &signing_key).expect("backup");

        let audit_key = store.audit_key(&vault).expect("reopen key");
        let mut audit = AuditLog::open(data.join("audit"), audit_key).expect("reopen");
        audit.append(event("item.update")).expect("newer event");
        assert!(matches!(
            restore_bundle_with_key(&bundle, &data, false, &signing_key),
            Err(BackupError::Rollback)
        ));
    }

    #[test]
    fn backup_rejects_existing_destination() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = Store::open(dir.path().join("vault.db")).expect("store");
        let key = AuditKey::generate();
        let bundle = dir.path().join("bundle");
        fs::create_dir_all(&bundle).expect("bundle");
        let mut audit = AuditLog::create(dir.path().join("audit"), key).expect("audit");
        let error = create_bundle(&store, &mut audit, &bundle, &AuditKey::generate());
        assert!(matches!(error, Err(BackupError::Invalid(_))));
    }

    #[test]
    fn restore_distinguishes_a_live_daemon_from_a_stale_socket() {
        let dir = tempfile::tempdir().expect("tempdir");
        let data = dir.path().join("data");
        fs::create_dir_all(&data).expect("data");
        let mut store = Store::open(data.join("vault.db")).expect("store");
        let vault = store
            .initialize_with_recovery(b"passphrase", KdfParams::new(256, 2, 1).unwrap())
            .expect("init")
            .0;
        let audit_key = store.audit_key(&vault).expect("audit key");
        let mut audit = AuditLog::create(data.join("audit"), audit_key).expect("audit");
        audit.append(event("item.create")).expect("event");
        let signing_key = store.audit_key(&vault).expect("signing key");
        let bundle = dir.path().join("bundle");
        create_bundle(&store, &mut audit, &bundle, &signing_key).expect("backup");

        let live = dir.path().join("live");
        fs::create_dir_all(&live).expect("live dir");
        let listener = std::os::unix::net::UnixListener::bind(live.join("agent.sock"))
            .expect("bind live socket");
        assert!(matches!(
            restore_bundle_with_key(&bundle, &live, false, &signing_key),
            Err(BackupError::DaemonRunning)
        ));
        drop(listener);

        let stale = dir.path().join("stale");
        fs::create_dir_all(&stale).expect("stale dir");
        let listener = std::os::unix::net::UnixListener::bind(stale.join("agent.sock"))
            .expect("bind stale socket");
        drop(listener);
        restore_bundle_with_key(&bundle, &stale, false, &signing_key)
            .expect("restore over a stale socket");
        assert!(stale.join("vault.db").exists());
    }

    #[test]
    fn backup_destination_kind_strings_are_stable() {
        assert_eq!(BackupDestinationKind::Local.as_str(), "local");
        assert_eq!(BackupDestinationKind::Nfs.as_str(), "nfs");
        assert_eq!(BackupDestinationKind::Smb.as_str(), "smb");
    }

    #[test]
    fn backup_schedule_defaults_are_stable() {
        let schedule = BackupSchedule::default();
        assert_eq!(schedule.frequency, BackupFrequency::Off);
        assert_eq!(schedule.time, "02:00");
        assert_eq!(schedule.weekday, 1);
        assert_eq!(schedule.timezone, "America/Chicago");
    }

    #[test]
    fn automatic_pruning_is_enabled_by_default_and_backward_compatible() {
        let config: BackupConfig = serde_json::from_str("{}").expect("empty config");
        assert!(config.prune.enabled);
        assert_eq!(config.prune.prune_at_percent, 80);
    }

    #[test]
    fn backup_destination_debug_redacts_the_password() {
        let destination = BackupDestination {
            server: "nas.home".to_owned(),
            password: "hunter2".to_owned(),
            ..BackupDestination::default()
        };
        let text = format!("{destination:?}");
        assert!(text.contains("<redacted>"));
        assert!(!text.contains("hunter2"));
    }

    #[test]
    fn now_rfc3339_is_a_parseable_timestamp() {
        let stamp = now_rfc3339().expect("clock");
        OffsetDateTime::parse(&stamp, &Rfc3339).expect("RFC 3339 timestamp");
        assert!(stamp.ends_with('Z'));
    }

    #[test]
    fn verify_rejects_a_manifest_with_an_unknown_version_or_format() {
        let dir = tempfile::tempdir().expect("tempdir");
        let bundle = dir.path().join("bundle");
        fs::create_dir_all(&bundle).expect("bundle");
        let key = AuditKey::generate();
        let base = serde_json::json!({
            "v": 1,
            "format": "lotus-bearer-backup-v1",
            "vault_id": "v",
            "created_at": "2026-01-01T00:00:00Z",
            "audit_head_seq": 0,
            "audit_head_hash": "0".repeat(64),
            "audit_public_key": key.verifying_key_hex(),
        });
        for (field, value) in [
            ("v", serde_json::json!(2)),
            ("format", serde_json::json!("some-other-format")),
        ] {
            let mut manifest = base.clone();
            manifest[field] = value;
            fs::write(
                bundle.join("manifest.json"),
                serde_json::to_vec(&manifest).expect("manifest"),
            )
            .expect("write manifest");
            let error = verify_backup_with_key(&bundle, &key).expect_err("unsupported manifest");
            assert!(
                matches!(error, BackupError::Invalid("unsupported backup manifest")),
                "{field}"
            );
        }
    }

    #[test]
    fn verify_rejects_a_manifest_that_disagrees_with_the_audit_head() {
        let dir = tempfile::tempdir().expect("tempdir");
        let data = dir.path().join("data");
        fs::create_dir_all(&data).expect("data");
        let mut store = Store::open(data.join("vault.db")).expect("store");
        let vault = store
            .initialize_with_recovery(b"passphrase", KdfParams::new(256, 2, 1).unwrap())
            .expect("init")
            .0;
        let audit_key = store.audit_key(&vault).expect("audit key");
        let mut audit = AuditLog::create(data.join("audit"), audit_key).expect("audit");
        audit.append(event("item.create")).expect("event");
        let signing_key = store.audit_key(&vault).expect("signing key");
        let bundle = dir.path().join("bundle");
        create_bundle(&store, &mut audit, &bundle, &signing_key).expect("backup");

        let original_manifest = fs::read(bundle.join("manifest.json")).expect("manifest");
        let original_signature = fs::read(bundle.join("manifest.sig")).expect("signature");
        for (field, value) in [
            ("audit_head_seq", serde_json::json!(1)),
            ("audit_head_hash", serde_json::json!("f".repeat(64))),
        ] {
            let mut manifest: serde_json::Value =
                serde_json::from_slice(&original_manifest).expect("manifest json");
            manifest[field] = value;
            let signature = signing_key
                .sign(&canonical_json(&manifest))
                .expect("re-sign manifest");
            fs::write(
                bundle.join("manifest.json"),
                serde_json::to_vec(&manifest).expect("manifest"),
            )
            .expect("write manifest");
            fs::write(bundle.join("manifest.sig"), hex::encode(signature)).expect("write sig");
            let error = verify_backup_with_key(&bundle, &signing_key).expect_err("head mismatch");
            assert!(
                matches!(
                    error,
                    BackupError::Invalid("backup and audit heads disagree")
                ),
                "{field}"
            );
            fs::write(bundle.join("manifest.json"), &original_manifest).expect("restore manifest");
            fs::write(bundle.join("manifest.sig"), &original_signature).expect("restore signature");
        }
    }

    #[test]
    fn restore_allows_a_newer_bundle_and_the_same_head() {
        let dir = tempfile::tempdir().expect("tempdir");
        let data = dir.path().join("data");
        fs::create_dir_all(&data).expect("data");
        let mut store = Store::open(data.join("vault.db")).expect("store");
        let vault = store
            .initialize_with_recovery(b"passphrase", KdfParams::new(256, 2, 1).unwrap())
            .expect("init")
            .0;
        let audit_key = store.audit_key(&vault).expect("audit key");
        let mut audit = AuditLog::create(data.join("audit"), audit_key).expect("audit");
        audit.append(event("item.create")).expect("event");
        let signing_key = store.audit_key(&vault).expect("signing key");
        let first = dir.path().join("first");
        create_bundle(&store, &mut audit, &first, &signing_key).expect("first backup");

        // A target that sits at the first bundle's head, so the second bundle is genuinely newer.
        let target = dir.path().join("target");
        fs::create_dir_all(&target).expect("target");
        fs::copy(first.join("vault.db"), target.join("vault.db")).expect("copy db");
        copy_audit(&first.join("audit"), &target.join("audit")).expect("copy audit");

        let audit_key = store.audit_key(&vault).expect("reopen key");
        let mut audit = AuditLog::open(data.join("audit"), audit_key).expect("reopen audit");
        audit.append(event("item.update")).expect("second event");
        let signing_key = store.audit_key(&vault).expect("signing key");
        let second = dir.path().join("second");
        create_bundle(&store, &mut audit, &second, &signing_key).expect("second backup");
        drop(audit);
        drop(store);

        restore_bundle_with_key(&second, &target, false, &signing_key)
            .expect("newer head restores");
        restore_bundle_with_key(&second, &target, false, &signing_key).expect("same head restores");
        assert_eq!(current_audit_head(&target).expect("head").0, Some(1));
    }

    #[test]
    fn restore_refuses_a_same_sequence_with_a_different_hash() {
        let dir = tempfile::tempdir().expect("tempdir");
        let data = dir.path().join("data");
        fs::create_dir_all(&data).expect("data");
        let mut store = Store::open(data.join("vault.db")).expect("store");
        let vault = store
            .initialize_with_recovery(b"passphrase", KdfParams::new(256, 2, 1).unwrap())
            .expect("init")
            .0;
        let audit_key = store.audit_key(&vault).expect("audit key");
        let mut audit = AuditLog::create(data.join("audit"), audit_key).expect("audit");
        audit.append(event("item.create")).expect("event");
        let signing_key = store.audit_key(&vault).expect("signing key");
        let base = dir.path().join("base");
        create_bundle(&store, &mut audit, &base, &signing_key).expect("base backup");

        let other = dir.path().join("other");
        fs::create_dir_all(&other).expect("other dir");
        fs::copy(base.join("vault.db"), other.join("vault.db")).expect("copy db");
        copy_audit(&base.join("audit"), &other.join("audit")).expect("copy audit");

        let audit_key = store.audit_key(&vault).expect("fork key");
        let mut audit = AuditLog::open(data.join("audit"), audit_key).expect("fork audit");
        audit.append(event("item.update")).expect("fork event");
        drop(audit);
        drop(store);

        let other_store = Store::open(other.join("vault.db")).expect("other store");
        let other_vault = other_store.unlock(b"passphrase").expect("unlock other");
        let other_key = other_store
            .audit_key(&other_vault)
            .expect("other audit key");
        let mut other_audit = AuditLog::open(other.join("audit"), other_key).expect("other audit");
        other_audit
            .append(event("item.delete"))
            .expect("other event");
        let other_signing = other_store
            .audit_key(&other_vault)
            .expect("other signing key");
        let divergent = dir.path().join("divergent");
        create_bundle(&other_store, &mut other_audit, &divergent, &other_signing)
            .expect("divergent backup");
        drop(other_audit);
        drop(other_store);

        assert_eq!(current_audit_head(&data).expect("head").0, Some(1));
        let error = restore_bundle_with_key(&divergent, &data, false, &other_signing)
            .expect_err("same sequence, different hash");
        assert!(matches!(error, BackupError::Rollback));
    }

    #[test]
    fn restore_refuses_a_bundle_from_another_vault() {
        let dir = tempfile::tempdir().expect("tempdir");
        let source_dir = dir.path().join("source");
        fs::create_dir_all(&source_dir).expect("source");
        let mut source = Store::open(source_dir.join("vault.db")).expect("source store");
        let vault = source
            .initialize_with_recovery(b"passphrase", KdfParams::new(256, 2, 1).unwrap())
            .expect("init")
            .0;
        let audit_key = source.audit_key(&vault).expect("audit key");
        let mut audit = AuditLog::create(source_dir.join("audit"), audit_key).expect("audit");
        audit.append(event("item.create")).expect("event");
        let signing_key = source.audit_key(&vault).expect("signing key");
        let bundle = dir.path().join("bundle");
        create_bundle(&source, &mut audit, &bundle, &signing_key).expect("backup");
        drop(audit);
        drop(source);

        let target_dir = dir.path().join("target");
        fs::create_dir_all(&target_dir).expect("target");
        let mut target = Store::open(target_dir.join("vault.db")).expect("target store");
        target
            .initialize_with_recovery(b"other passphrase", KdfParams::new(256, 2, 1).unwrap())
            .expect("target init");
        drop(target);

        let error = restore_bundle_with_key(&bundle, &target_dir, false, &signing_key)
            .expect_err("foreign vault");
        assert!(matches!(error, BackupError::VaultMismatch));
    }
}
