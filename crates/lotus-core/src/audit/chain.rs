use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Duration;

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use hkdf::Hkdf;
use ml_dsa::{
    EncodedSignature, KeyExport, KeyInit, Keypair, MlDsa65, Signature, SignatureEncoding, Signer,
    SigningKey, Verifier, VerifyingKey,
};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use time::OffsetDateTime;
use zeroize::Zeroizing;

use crate::aead;
use crate::audit::AuditError;
use crate::audit::event::{AuditEvent, EventInput, ZERO_HASH, canonical_json, now_rfc3339};
use crate::audit::verify::{
    BundleManifest, PublicKeyFile, checkpoint_path, segment_files, segment_path,
};

pub const CHECKPOINT_ALGORITHM: &str = "ml-dsa-65";
const AUDIT_ENCRYPTION_INFO: &[u8] = b"lotus-bearer:audit-encryption:v1";
const ENCRYPTED_RECORD_ALGORITHM: &str = "xchacha20poly1305";
const ENCRYPTED_RECORD_AAD_PREFIX: &[u8] = b"lotus-bearer:audit-event:v1";
const DEFAULT_MAX_SEGMENT_BYTES: u64 = 64 * 1024 * 1024;
const DEFAULT_CHECKPOINT_EVERY: u64 = 1_000;
const SEGMENT_MAX_AGE: Duration = Duration::from_secs(24 * 60 * 60);

/// The ML-DSA-65 checkpoint signing key. It is held only by the daemon.
/// The seed is also the domain-separated input for the audit segment AEAD key,
/// so a locked daemon has neither the signing key nor the decryption key.
pub struct AuditKey {
    signing: SigningKey<MlDsa65>,
    encryption: Zeroizing<[u8; 32]>,
}

impl AuditKey {
    pub fn generate() -> Self {
        let mut seed = Zeroizing::new([0u8; 32]);
        getrandom::fill(seed.as_mut()).expect("operating system randomness");
        Self::from_seed(seed.as_ref()).expect("valid audit seed")
    }

    pub fn from_seed(seed: &[u8]) -> Result<Self, AuditError> {
        if seed.len() != 32 {
            return Err(AuditError::Signature("bad signing seed length".into()));
        }
        let signing = SigningKey::<MlDsa65>::new_from_slice(seed)
            .map_err(|_| AuditError::Signature("bad signing seed".into()))?;
        let mut encryption = Zeroizing::new([0u8; 32]);
        let hkdf = Hkdf::<Sha256>::new(None, seed);
        hkdf.expand(AUDIT_ENCRYPTION_INFO, encryption.as_mut())
            .map_err(|_| AuditError::Crypto("audit key derivation failed".into()))?;
        Ok(Self {
            signing,
            encryption,
        })
    }

    pub(crate) fn encryption_key(&self) -> &[u8; 32] {
        &self.encryption
    }

    pub fn verifying_key(&self) -> Vec<u8> {
        self.signing.verifying_key().to_bytes().as_slice().to_vec()
    }

    pub fn verifying_key_hex(&self) -> String {
        hex::encode(self.verifying_key())
    }

    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>, AuditError> {
        let signature = self
            .signing
            .try_sign(message)
            .map_err(|_| AuditError::Signature("signing failed".into()))?;
        Ok(signature.to_bytes().as_slice().to_vec())
    }
}

/// Verify a detached ML-DSA-65 signature over a message.
pub fn verify_signature(
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), AuditError> {
    let verifying_key = VerifyingKey::<MlDsa65>::new_from_slice(public_key)
        .map_err(|_| AuditError::Signature("bad verifying key".into()))?;
    let encoded = EncodedSignature::<MlDsa65>::try_from(signature)
        .map_err(|_| AuditError::Signature("bad signature length".into()))?;
    let signature = Signature::<MlDsa65>::decode(&encoded)
        .ok_or_else(|| AuditError::Signature("bad signature encoding".into()))?;
    verifying_key
        .verify(message, &signature)
        .map_err(|_| AuditError::Signature("signature mismatch".into()))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Checkpoint {
    pub v: u8,
    pub segment: u64,
    pub first_seq: u64,
    pub last_seq: u64,
    pub head_hash: String,
    pub ts: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckpointFile {
    pub v: u8,
    pub algorithm: String,
    pub checkpoint: Checkpoint,
    pub public_key: String,
    pub signature: String,
}

/// The on-disk form of one encrypted audit event. The clear fields are
/// metadata only: sequence, event hash and a random nonce. The event body is
/// XChaCha20-Poly1305 ciphertext in `ct`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct EncryptedRecord {
    v: u8,
    alg: String,
    seq: u64,
    hash: String,
    nonce: String,
    ct: String,
}

fn record_aad(segment: u64, seq: u64) -> Vec<u8> {
    let mut aad = Vec::with_capacity(ENCRYPTED_RECORD_AAD_PREFIX.len() + 16);
    aad.extend_from_slice(ENCRYPTED_RECORD_AAD_PREFIX);
    aad.extend_from_slice(&segment.to_be_bytes());
    aad.extend_from_slice(&seq.to_be_bytes());
    aad
}

fn encrypt_event_line(
    key: &[u8; 32],
    segment: u64,
    event: &AuditEvent,
) -> Result<Vec<u8>, AuditError> {
    let mut nonce = [0u8; aead::NONCE_LEN];
    getrandom::fill(&mut nonce)
        .map_err(|_| AuditError::Crypto("audit nonce generation failed".into()))?;
    let mut plaintext = event.to_line()?;
    if plaintext.last() == Some(&b'\n') {
        plaintext.pop();
    }
    let ciphertext = aead::seal(key, &nonce, &record_aad(segment, event.seq), &plaintext)
        .map_err(|error| AuditError::Crypto(error.to_string()))?;
    let record = EncryptedRecord {
        v: 1,
        alg: ENCRYPTED_RECORD_ALGORITHM.to_owned(),
        seq: event.seq,
        hash: event.hash.clone(),
        nonce: URL_SAFE_NO_PAD.encode(nonce),
        ct: URL_SAFE_NO_PAD.encode(ciphertext),
    };
    let mut line = serde_json::to_vec(&record)?;
    line.push(b'\n');
    Ok(line)
}

fn decrypt_event_line(key: &[u8; 32], segment: u64, line: &str) -> Result<AuditEvent, AuditError> {
    let record: EncryptedRecord = serde_json::from_str(line)?;
    if record.v != 1 || record.alg != ENCRYPTED_RECORD_ALGORITHM {
        return Err(AuditError::Invalid("unsupported encrypted audit record"));
    }
    let nonce: [u8; aead::NONCE_LEN] = URL_SAFE_NO_PAD
        .decode(record.nonce.as_bytes())
        .map_err(|_| AuditError::Invalid("bad audit nonce"))?
        .try_into()
        .map_err(|_| AuditError::Invalid("bad audit nonce length"))?;
    let ciphertext = URL_SAFE_NO_PAD
        .decode(record.ct.as_bytes())
        .map_err(|_| AuditError::Invalid("bad audit ciphertext"))?;
    let plaintext = aead::open(key, &nonce, &record_aad(segment, record.seq), &ciphertext)
        .map_err(|error| AuditError::Crypto(error.to_string()))?;
    let plaintext = std::str::from_utf8(&plaintext)
        .map_err(|_| AuditError::Invalid("audit plaintext is not UTF-8"))?;
    let event = AuditEvent::parse_line(plaintext)?;
    if event.seq != record.seq {
        return Err(AuditError::Invalid("encrypted audit sequence mismatch"));
    }
    if event.hash != record.hash {
        return Err(AuditError::Invalid("encrypted audit hash mismatch"));
    }
    Ok(event)
}

/// Parse either a legacy plaintext event line or an encrypted record.
pub(crate) fn parse_segment_line(
    key: Option<&[u8; 32]>,
    segment: u64,
    line: &str,
) -> Result<AuditEvent, AuditError> {
    let value: serde_json::Value = serde_json::from_str(line)?;
    if value.get("alg").is_some() {
        let key = key.ok_or(AuditError::Invalid(
            "encrypted audit segment requires the audit key",
        ))?;
        decrypt_event_line(key, segment, line)
    } else {
        AuditEvent::parse_line(line)
    }
}

struct Segment {
    index: u64,
    path: PathBuf,
    file: File,
    bytes: u64,
    events: u64,
    first_seq: u64,
    last_seq: Option<u64>,
    head_hash: String,
    opened_at: OffsetDateTime,
}

/// The append-only audit log. Every append is written and fsynced before the
/// caller performs the action it describes.
pub struct AuditLog {
    dir: PathBuf,
    current: Option<Segment>,
    key: AuditKey,
    max_segment_bytes: u64,
    checkpoint_every: u64,
    total_events: u64,
    head_seq: Option<u64>,
    head_hash: String,
    poisoned: bool,
    closed: bool,
    #[cfg(test)]
    fail_next_sync: bool,
}

impl AuditLog {
    /// Create a new audit log. Fails if the directory already contains segments.
    pub fn create(dir: impl AsRef<Path>, key: AuditKey) -> Result<Self, AuditError> {
        let dir = dir.as_ref().to_path_buf();
        fs::create_dir_all(dir.join("segments"))?;
        fs::create_dir_all(dir.join("checkpoints"))?;

        if !segment_files(&dir)?.is_empty() {
            return Err(AuditError::Bundle(
                "audit directory already contains segments".into(),
            ));
        }

        let mut log = Self {
            dir,
            current: None,
            key,
            max_segment_bytes: DEFAULT_MAX_SEGMENT_BYTES,
            checkpoint_every: DEFAULT_CHECKPOINT_EVERY,
            total_events: 0,
            head_seq: None,
            head_hash: ZERO_HASH.to_owned(),
            poisoned: false,
            closed: false,
            #[cfg(test)]
            fail_next_sync: false,
        };
        log.write_public_key()?;
        log.open_new_segment(0, 0, ZERO_HASH.to_owned(), true)?;
        Ok(log)
    }

    /// Open an existing audit log, verify its chain and resume appending.
    pub fn open(dir: impl AsRef<Path>, key: AuditKey) -> Result<Self, AuditError> {
        let dir = dir.as_ref().to_path_buf();
        fs::create_dir_all(dir.join("segments"))?;
        fs::create_dir_all(dir.join("checkpoints"))?;

        let files = segment_files(&dir)?;
        if files.is_empty() {
            return Self::create(dir, key);
        }

        let mut expected_seq = 0u64;
        let mut prev_hash = ZERO_HASH.to_owned();
        let mut total_events = 0u64;
        let mut last = None;
        let public_key = key.verifying_key();
        let public_key_path = dir.join("pubkey.json");
        if !public_key_path.exists() {
            return Err(AuditError::Bundle("audit public key is missing".into()));
        }
        let stored_public_key: PublicKeyFile =
            serde_json::from_slice(&fs::read(&public_key_path)?)?;
        if stored_public_key.public_key != hex::encode(&public_key) {
            return Err(AuditError::Signature(
                "audit key does not match the stored public key".into(),
            ));
        }
        let encryption = key.encryption_key();

        for (position, path) in files.iter().enumerate() {
            let mut summary = scan_segment(path, expected_seq, &prev_hash, Some(encryption))?;
            let checkpoint = checkpoint_path(&dir, summary.index);
            if checkpoint.exists() {
                verify_checkpoint_against(&dir, &summary, &public_key)?;
            } else if position + 1 != files.len() {
                return Err(AuditError::Checkpoint(format!(
                    "segment {} has no checkpoint",
                    summary.index
                )));
            }
            if summary.plaintext {
                migrate_plaintext_segment(path, summary.index, encryption)?;
                summary.plaintext = false;
                summary.bytes = fs::metadata(path)?.len();
            }
            expected_seq = summary.last_seq + 1;
            prev_hash = summary.head_hash.clone();
            total_events += summary.events;
            last = Some(summary);
        }

        let last = last.expect("non-empty list");
        let checkpoint_exists = checkpoint_path(&dir, last.index).exists();

        let mut log = Self {
            dir,
            current: None,
            key,
            max_segment_bytes: DEFAULT_MAX_SEGMENT_BYTES,
            checkpoint_every: DEFAULT_CHECKPOINT_EVERY,
            total_events,
            head_seq: Some(last.last_seq),
            head_hash: last.head_hash.clone(),
            poisoned: false,
            closed: false,
            #[cfg(test)]
            fail_next_sync: false,
        };
        log.check_public_key()?;

        if checkpoint_exists {
            log.open_new_segment(last.index + 1, last.last_seq + 1, last.head_hash, true)?;
        } else {
            log.open_existing_segment(&last)?;
        }

        Ok(log)
    }

    pub fn with_limits(mut self, max_segment_bytes: u64, checkpoint_every: u64) -> Self {
        self.max_segment_bytes = max_segment_bytes.max(1);
        self.checkpoint_every = checkpoint_every.max(1);
        self
    }

    pub fn public_key_hex(&self) -> String {
        self.key.verifying_key_hex()
    }

    pub fn event_count(&self) -> u64 {
        self.total_events
    }

    pub fn head(&self) -> (Option<u64>, String) {
        (self.head_seq, self.head_hash.clone())
    }

    #[cfg(test)]
    fn fail_next_sync_for_test(&mut self) {
        self.fail_next_sync = true;
    }

    /// Read and decrypt every event in this log without changing it. The
    /// caller holds the unlocked `AuditKey`; a locked daemon has no key and
    /// therefore cannot read event bodies.
    pub fn read_events(&self) -> Result<Vec<AuditEvent>, AuditError> {
        let mut events = Vec::new();
        for path in segment_files(&self.dir)? {
            events.extend(read_segment_events(&path, self.key.encryption_key())?);
        }
        Ok(events)
    }

    /// Append one event. The write is fsynced before this returns.
    pub fn append(&mut self, input: EventInput) -> Result<AuditEvent, AuditError> {
        if self.poisoned {
            return Err(AuditError::Poisoned);
        }
        if self.closed {
            return Err(AuditError::Invalid("audit log is closed"));
        }

        self.rotate_if_needed()?;

        let (seq, prev_hash) = {
            let segment = self
                .current
                .as_ref()
                .ok_or(AuditError::Invalid("audit log has no open segment"))?;
            (
                segment
                    .last_seq
                    .map(|value| value + 1)
                    .unwrap_or(segment.first_seq),
                segment.head_hash.clone(),
            )
        };

        let event = AuditEvent::seal(input.clone(), seq, &prev_hash)?;
        let current_index = self.current.as_ref().expect("segment checked").index;
        let mut line = encrypt_event_line(self.key.encryption_key(), current_index, &event)?;

        // Roll before writing when the line fits in the current segment.
        let fits = {
            let segment = self.current.as_ref().expect("segment checked");
            segment.events == 0 || segment.bytes + line.len() as u64 <= self.max_segment_bytes
        };
        let event = if fits {
            event
        } else {
            self.roll()?;
            let (seq, prev_hash, next_index) = {
                let segment = self.current.as_ref().expect("new segment");
                (
                    segment
                        .last_seq
                        .map(|value| value + 1)
                        .unwrap_or(segment.first_seq),
                    segment.head_hash.clone(),
                    segment.index,
                )
            };
            let event = AuditEvent::seal(input, seq, &prev_hash)?;
            line = encrypt_event_line(self.key.encryption_key(), next_index, &event)?;
            event
        };

        {
            let segment = self
                .current
                .as_mut()
                .ok_or(AuditError::Invalid("audit log has no open segment"))?;
            let previous_len = segment.bytes;
            #[cfg(test)]
            let inject_sync_failure = std::mem::take(&mut self.fail_next_sync);

            let write = (|| -> std::io::Result<()> {
                segment.file.write_all(&line)?;
                segment.file.flush()?;
                #[cfg(test)]
                if inject_sync_failure {
                    return Err(std::io::Error::other("injected audit sync failure"));
                }
                segment.file.sync_data()?;
                Ok(())
            })();

            if let Err(error) = write {
                let _ = segment.file.set_len(previous_len);
                let _ = segment.file.sync_all();
                self.poisoned = true;
                return Err(error.into());
            }

            segment.bytes += line.len() as u64;
            segment.events += 1;
            segment.last_seq = Some(event.seq);
            segment.head_hash = event.hash.clone();
        }
        self.total_events += 1;
        self.head_seq = Some(event.seq);
        self.head_hash = event.hash.clone();

        if self
            .current
            .as_ref()
            .is_some_and(|segment| segment.events >= self.checkpoint_every)
            && let Err(error) = self.roll()
        {
            self.poisoned = true;
            return Err(error);
        }

        Ok(event)
    }

    /// The directory holding this log's segments and checkpoints.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Close the current segment and write its signed checkpoint.
    pub fn close(&mut self) -> Result<(), AuditError> {
        if self.closed {
            return Ok(());
        }
        if let Some(segment) = self.current.as_ref()
            && segment.events > 0
        {
            self.write_checkpoint(segment)?;
        }
        if let Some(segment) = self.current.as_ref() {
            segment.file.sync_all()?;
        }
        if let Some(segment) = self.current.as_ref()
            && segment.events == 0
        {
            let path = segment.path.clone();
            self.current = None;
            let _ = fs::remove_file(path);
        }
        self.closed = true;
        Ok(())
    }

    /// Export a self-contained bundle for offline verification.
    pub fn export_bundle(&mut self, dest: impl AsRef<Path>) -> Result<PathBuf, AuditError> {
        self.close()?;
        let dest = dest.as_ref().to_path_buf();
        fs::create_dir_all(dest.join("segments"))?;
        fs::create_dir_all(dest.join("checkpoints"))?;

        let segments = segment_files(&self.dir)?;
        let mut segment_names = Vec::new();
        for path in &segments {
            let name = path
                .file_name()
                .ok_or(AuditError::Bundle("bad segment name".into()))?
                .to_string_lossy()
                .into_owned();
            fs::copy(path, dest.join("segments").join(&name))?;
            segment_names.push(name);
        }

        let mut checkpoint_names = Vec::new();
        for path in checkpoint_files(&self.dir)? {
            let name = path
                .file_name()
                .ok_or(AuditError::Bundle("bad checkpoint name".into()))?
                .to_string_lossy()
                .into_owned();
            fs::copy(&path, dest.join("checkpoints").join(&name))?;
            checkpoint_names.push(name);
        }

        let public_key = PublicKeyFile {
            v: 1,
            algorithm: CHECKPOINT_ALGORITHM.to_owned(),
            public_key: self.public_key_hex(),
        };
        write_json(&dest.join("pubkey.json"), &public_key)?;

        let (head_seq, head_hash) = self.head();
        let manifest = BundleManifest {
            v: 1,
            format: "lotus-audit-bundle".to_owned(),
            head_seq,
            head_hash,
            segments: segment_names,
            checkpoints: checkpoint_names,
        };
        write_json(&dest.join("manifest.json"), &manifest)?;

        Ok(dest)
    }

    fn open_new_segment(
        &mut self,
        index: u64,
        first_seq: u64,
        head_hash: String,
        create_new: bool,
    ) -> Result<(), AuditError> {
        let path = segment_path(&self.dir, index);
        let file = if create_new {
            OpenOptions::new()
                .create_new(true)
                .append(true)
                .open(&path)?
        } else {
            OpenOptions::new().create(true).append(true).open(&path)?
        };
        self.current = Some(Segment {
            index,
            path,
            file,
            bytes: 0,
            events: 0,
            first_seq,
            last_seq: None,
            head_hash,
            opened_at: OffsetDateTime::now_utc(),
        });
        Ok(())
    }

    fn open_existing_segment(&mut self, summary: &SegmentSummary) -> Result<(), AuditError> {
        let path = segment_path(&self.dir, summary.index);
        let file = OpenOptions::new().append(true).open(&path)?;
        self.current = Some(Segment {
            index: summary.index,
            path,
            file,
            bytes: summary.bytes,
            events: summary.events,
            first_seq: summary.first_seq,
            last_seq: Some(summary.last_seq),
            head_hash: summary.head_hash.clone(),
            opened_at: OffsetDateTime::now_utc(),
        });
        Ok(())
    }

    fn rotate_if_needed(&mut self) -> Result<(), AuditError> {
        let should_rotate = self.current.as_ref().is_some_and(|segment| {
            segment.events > 0
                && (segment.bytes >= self.max_segment_bytes
                    || OffsetDateTime::now_utc() - segment.opened_at > SEGMENT_MAX_AGE)
        });
        if should_rotate {
            self.roll()?;
        }
        Ok(())
    }

    fn roll(&mut self) -> Result<(), AuditError> {
        let Some(segment) = self.current.take() else {
            return Ok(());
        };
        if segment.events > 0 {
            self.write_checkpoint(&segment)?;
        }
        segment.file.sync_all()?;

        let next_index = segment.index + 1;
        let next_first = segment
            .last_seq
            .map(|value| value + 1)
            .unwrap_or(segment.first_seq);
        let next_head = segment.head_hash.clone();
        self.open_new_segment(next_index, next_first, next_head, true)?;
        sync_dir(&self.dir.join("segments"))?;
        Ok(())
    }

    fn write_checkpoint(&self, segment: &Segment) -> Result<(), AuditError> {
        if segment.events == 0 {
            return Ok(());
        }
        let checkpoint = Checkpoint {
            v: 1,
            segment: segment.index,
            first_seq: segment.first_seq,
            last_seq: segment
                .last_seq
                .ok_or_else(|| AuditError::Checkpoint("empty segment".into()))?,
            head_hash: segment.head_hash.clone(),
            ts: now_rfc3339(),
        };
        let canonical = canonical_json(&serde_json::to_value(&checkpoint)?);
        let signature = self.key.sign(&canonical)?;
        let file = CheckpointFile {
            v: 1,
            algorithm: CHECKPOINT_ALGORITHM.to_owned(),
            checkpoint,
            public_key: self.public_key_hex(),
            signature: hex::encode(signature),
        };

        let path = checkpoint_path(&self.dir, segment.index);
        if path.exists() {
            let existing = read_checkpoint(&self.dir, segment.index)?;
            if existing.checkpoint == file.checkpoint {
                return Ok(());
            }
            return Err(AuditError::Checkpoint(
                "a different checkpoint already exists".into(),
            ));
        }
        write_json(&path, &file)?;
        sync_dir(&self.dir.join("checkpoints"))?;
        Ok(())
    }

    fn write_public_key(&self) -> Result<(), AuditError> {
        let file = PublicKeyFile {
            v: 1,
            algorithm: CHECKPOINT_ALGORITHM.to_owned(),
            public_key: self.public_key_hex(),
        };
        write_json(&self.dir.join("pubkey.json"), &file)
    }

    fn check_public_key(&self) -> Result<(), AuditError> {
        let path = self.dir.join("pubkey.json");
        if !path.exists() {
            return Err(AuditError::Bundle("audit public key is missing".into()));
        }
        let file: PublicKeyFile = serde_json::from_slice(&fs::read(path)?)?;
        if file.public_key != self.public_key_hex() {
            return Err(AuditError::Signature(
                "audit key does not match the stored public key".into(),
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone)]
pub struct SegmentSummary {
    pub index: u64,
    pub first_seq: u64,
    pub last_seq: u64,
    pub head_hash: String,
    pub events: u64,
    pub bytes: u64,
    /// True when at least one legacy plaintext line was found. The segment is
    /// migrated to encrypted records on open.
    pub plaintext: bool,
}

fn verify_checkpoint_against(
    dir: &Path,
    summary: &SegmentSummary,
    public_key: &[u8],
) -> Result<(), AuditError> {
    let file = read_checkpoint(dir, summary.index)?;
    if file.public_key != hex::encode(public_key) {
        return Err(AuditError::Signature(
            "checkpoint public key does not match the log key".into(),
        ));
    }
    if file.checkpoint.first_seq != summary.first_seq
        || file.checkpoint.last_seq != summary.last_seq
        || file.checkpoint.head_hash != summary.head_hash
    {
        return Err(AuditError::Checkpoint(
            "segment does not match its checkpoint".into(),
        ));
    }
    let canonical = canonical_json(&serde_json::to_value(&file.checkpoint)?);
    let signature = hex::decode(&file.signature)
        .map_err(|_| AuditError::Signature("bad checkpoint signature hex".into()))?;
    verify_signature(public_key, &canonical, &signature)
}

fn scan_segment(
    path: &Path,
    expected_seq: u64,
    expected_prev: &str,
    key: Option<&[u8; 32]>,
) -> Result<SegmentSummary, AuditError> {
    let data = fs::read_to_string(path)?;
    let index = segment_index(path).ok_or_else(|| AuditError::Bundle("bad segment name".into()))?;
    let mut seq = expected_seq;
    let mut prev = expected_prev.to_owned();
    let mut first_seq = None;
    let mut events = 0u64;
    let mut plaintext = false;

    for (line_number, line) in data.lines().enumerate() {
        if line.trim().is_empty() {
            return Err(AuditError::Chain {
                seq,
                reason: format!("blank line {}", line_number + 1),
            });
        }
        if line.contains("\"alg\"") {
            // The marker is only a fast path; the decryptor still checks the
            // complete record and its AAD.
        } else {
            plaintext = true;
        }
        let value: serde_json::Value =
            serde_json::from_str(line).map_err(|error| AuditError::Chain {
                seq,
                reason: error.to_string(),
            })?;
        if value.get("alg").is_none() {
            plaintext = true;
        }
        let event = parse_segment_line(key, index, line).map_err(|error| AuditError::Chain {
            seq,
            reason: error.to_string(),
        })?;
        if event.seq != seq {
            return Err(AuditError::Chain {
                seq,
                reason: format!("expected seq {seq}, found {}", event.seq),
            });
        }
        if event.prev_hash != prev {
            return Err(AuditError::Chain {
                seq: event.seq,
                reason: "prev_hash mismatch".into(),
            });
        }
        first_seq.get_or_insert(event.seq);
        prev = event.hash.clone();
        seq += 1;
        events += 1;
    }

    if events == 0 {
        return Err(AuditError::Bundle("empty segment".into()));
    }

    Ok(SegmentSummary {
        index,
        first_seq: first_seq.expect("events > 0"),
        last_seq: seq - 1,
        head_hash: prev,
        events,
        bytes: data.len() as u64,
        plaintext,
    })
}

/// Rewrite a legacy plaintext segment as encrypted records. The original file
/// is replaced atomically after the encrypted replacement is fsynced, so a
/// crash leaves either the old plaintext file or the new encrypted file.
fn migrate_plaintext_segment(path: &Path, index: u64, key: &[u8; 32]) -> Result<(), AuditError> {
    let data = fs::read_to_string(path)?;
    let mut encrypted = Vec::with_capacity(data.len() + data.len() / 4);
    for (line_number, line) in data.lines().enumerate() {
        if line.trim().is_empty() {
            return Err(AuditError::Chain {
                seq: 0,
                reason: format!("blank line {}", line_number + 1),
            });
        }
        let event = parse_segment_line(Some(key), index, line)?;
        encrypted.extend_from_slice(&encrypt_event_line(key, index, &event)?);
    }
    let tmp = path.with_extension("jsonl.tmp");
    {
        let mut file = File::create(&tmp)?;
        file.write_all(&encrypted)?;
        file.sync_all()?;
    }
    fs::rename(&tmp, path)?;
    if let Some(parent) = path.parent() {
        sync_dir(parent)?;
    }
    Ok(())
}

pub(crate) fn read_segment_events(
    path: &Path,
    key: &[u8; 32],
) -> Result<Vec<AuditEvent>, AuditError> {
    let index = segment_index(path).ok_or_else(|| AuditError::Bundle("bad segment name".into()))?;
    let data = fs::read_to_string(path)?;
    let mut events = Vec::new();
    for (line_number, line) in data.lines().enumerate() {
        if line.trim().is_empty() {
            return Err(AuditError::Chain {
                seq: 0,
                reason: format!("blank line {}", line_number + 1),
            });
        }
        events.push(parse_segment_line(Some(key), index, line)?);
    }
    Ok(events)
}

pub(crate) fn read_checkpoint(dir: &Path, index: u64) -> Result<CheckpointFile, AuditError> {
    let path = checkpoint_path(dir, index);
    let file: CheckpointFile = serde_json::from_slice(&fs::read(&path)?)?;
    if file.v != 1 || file.algorithm != CHECKPOINT_ALGORITHM {
        return Err(AuditError::Checkpoint("unsupported checkpoint".into()));
    }
    Ok(file)
}

fn checkpoint_files(dir: &Path) -> Result<Vec<PathBuf>, AuditError> {
    let mut files = Vec::new();
    let checkpoints = dir.join("checkpoints");
    if !checkpoints.exists() {
        return Ok(files);
    }
    for entry in fs::read_dir(checkpoints)? {
        let path = entry?.path();
        if path.extension().and_then(|value| value.to_str()) == Some("json") {
            files.push(path);
        }
    }
    files.sort();
    Ok(files)
}

fn segment_index(path: &Path) -> Option<u64> {
    path.file_stem()
        .and_then(|value| value.to_str())
        .and_then(|value| u64::from_str_radix(value, 16).ok())
}

pub(crate) fn write_json(path: &Path, value: &impl Serialize) -> Result<(), AuditError> {
    let bytes = serde_json::to_vec(value)?;
    let tmp = path.with_extension("tmp");
    {
        let mut file = File::create(&tmp)?;
        file.write_all(&bytes)?;
        file.sync_all()?;
    }
    fs::rename(&tmp, path)?;
    if let Some(parent) = path.parent() {
        sync_dir(parent)?;
    }
    Ok(())
}

pub(crate) fn sync_dir(path: &Path) -> Result<(), AuditError> {
    File::open(path)?.sync_all()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::event::{ActorType, Decision, EventInput};

    fn input(index: u64) -> EventInput {
        EventInput::new(
            ActorType::Agent,
            "example-agent",
            "item.reveal",
            Decision::Allow,
            format!("req:{index:06}"),
        )
        .target(format!("item:{index:04}"))
        .reason("policy:research-read")
    }

    #[test]
    fn append_and_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let seed = [7u8; 32];
        let key = AuditKey::from_seed(&seed).unwrap();
        let public = key.verifying_key();
        let mut log = AuditLog::create(dir.path(), key).unwrap();
        for index in 0..10 {
            log.append(input(index)).unwrap();
        }
        assert_eq!(log.event_count(), 10);
        log.close().unwrap();

        let mut reopened = AuditLog::open(dir.path(), AuditKey::from_seed(&seed).unwrap()).unwrap();
        assert_eq!(reopened.event_count(), 10);
        reopened.append(input(10)).unwrap();
        assert_eq!(reopened.event_count(), 11);

        // A different key is refused because the stored public key differs.
        let bad = AuditLog::open(dir.path(), AuditKey::generate());
        assert!(bad.is_err());
        assert!(!public.is_empty());
    }

    #[test]
    fn sync_failure_poisons_the_log_and_rolls_back_the_line() {
        let dir = tempfile::tempdir().unwrap();
        let key = AuditKey::from_seed(&[9u8; 32]).unwrap();
        let mut log = AuditLog::create(dir.path(), key).unwrap();
        log.append(input(0)).unwrap();
        let segment = segment_path(dir.path(), 0);
        let bytes_before = fs::metadata(&segment).unwrap().len();
        let head_before = log.head();
        let count_before = log.event_count();

        log.fail_next_sync_for_test();
        let error = log.append(input(1)).unwrap_err();
        assert!(matches!(error, AuditError::Io(_)), "{error}");

        assert_eq!(log.event_count(), count_before);
        assert_eq!(log.head(), head_before);
        assert_eq!(fs::metadata(&segment).unwrap().len(), bytes_before);
        assert!(matches!(log.append(input(2)), Err(AuditError::Poisoned)));
    }

    #[test]
    fn checkpoint_signature_verifies() {
        let dir = tempfile::tempdir().unwrap();
        let key = AuditKey::generate();
        let public = key.verifying_key();
        let mut log = AuditLog::create(dir.path(), key).unwrap();
        log.append(input(0)).unwrap();
        log.close().unwrap();

        let checkpoint = read_checkpoint(dir.path(), 0).unwrap();
        assert_eq!(checkpoint.checkpoint.last_seq, 0);
        assert_eq!(checkpoint.public_key, hex::encode(&public));
        let canonical = canonical_json(&serde_json::to_value(&checkpoint.checkpoint).unwrap());
        let signature = hex::decode(&checkpoint.signature).unwrap();
        verify_signature(&public, &canonical, &signature).unwrap();
    }

    #[test]
    fn open_rejects_a_tampered_checkpoint() {
        let dir = tempfile::tempdir().unwrap();
        let seed = [5u8; 32];
        let mut log = AuditLog::create(dir.path(), AuditKey::from_seed(&seed).unwrap()).unwrap();
        log.append(input(0)).unwrap();
        log.close().unwrap();

        let path = checkpoint_path(dir.path(), 0);
        let mut checkpoint: CheckpointFile =
            serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        let mut signature = checkpoint.signature.into_bytes();
        signature[0] = if signature[0] == b'0' { b'1' } else { b'0' };
        checkpoint.signature = String::from_utf8(signature).unwrap();
        fs::write(&path, serde_json::to_vec(&checkpoint).unwrap()).unwrap();

        assert!(AuditLog::open(dir.path(), AuditKey::from_seed(&seed).unwrap()).is_err());
    }

    #[test]
    fn encrypted_segments_do_not_contain_event_text() {
        let dir = tempfile::tempdir().unwrap();
        let mut log =
            AuditLog::create(dir.path(), AuditKey::from_seed(&[8u8; 32]).unwrap()).unwrap();
        log.append(input(0)).unwrap();
        log.close().unwrap();
        let path = &segment_files(dir.path()).unwrap()[0];
        let data = fs::read_to_string(path).unwrap();
        assert!(!data.contains("item.reveal"), "{data}");
        assert!(!data.contains("example-agent"), "{data}");
        assert!(!data.contains("\"allow\""), "{data}");
        assert!(data.contains("\"ct\":"));
    }

    #[test]
    fn legacy_plaintext_segments_are_migrated() {
        let dir = tempfile::tempdir().unwrap();
        let seed = [6u8; 32];
        let mut log = AuditLog::create(dir.path(), AuditKey::from_seed(&seed).unwrap()).unwrap();
        log.append(input(0)).unwrap();
        log.append(input(1)).unwrap();
        let events = log.read_events().unwrap();
        log.close().unwrap();

        let path = segment_files(dir.path()).unwrap()[0].clone();
        let mut plaintext = Vec::new();
        for event in events {
            plaintext.extend(event.to_line().unwrap());
        }
        fs::write(&path, &plaintext).unwrap();

        let mut reopened = AuditLog::open(dir.path(), AuditKey::from_seed(&seed).unwrap()).unwrap();
        assert_eq!(reopened.event_count(), 2);
        assert_eq!(reopened.read_events().unwrap().len(), 2);
        let data = fs::read_to_string(&path).unwrap();
        assert!(!data.contains("item.reveal"), "{data}");
        assert!(data.contains("\"ct\":"));
        reopened.append(input(2)).unwrap();
        assert_eq!(reopened.event_count(), 3);
    }

    #[test]
    fn wrong_key_does_not_migrate_a_plaintext_segment() {
        let dir = tempfile::tempdir().unwrap();
        let seed = [4u8; 32];
        let mut log = AuditLog::create(dir.path(), AuditKey::from_seed(&seed).unwrap()).unwrap();
        log.append(input(0)).unwrap();
        let events = log.read_events().unwrap();
        log.close().unwrap();
        let path = segment_files(dir.path()).unwrap()[0].clone();
        let mut plaintext = Vec::new();
        for event in events {
            plaintext.extend(event.to_line().unwrap());
        }
        fs::write(&path, &plaintext).unwrap();
        let before = fs::read(&path).unwrap();

        assert!(AuditLog::open(dir.path(), AuditKey::generate()).is_err());
        assert_eq!(fs::read(&path).unwrap(), before);
        assert!(AuditLog::open(dir.path(), AuditKey::from_seed(&seed).unwrap()).is_ok());
    }
}
