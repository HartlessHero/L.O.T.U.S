use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use super::AuditError;
use super::chain::{
    AuditKey, CHECKPOINT_ALGORITHM, parse_segment_line, read_checkpoint, verify_signature,
};
use super::event::{ZERO_HASH, canonical_json};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublicKeyFile {
    pub v: u8,
    pub algorithm: String,
    pub public_key: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BundleManifest {
    pub v: u8,
    pub format: String,
    pub head_seq: Option<u64>,
    pub head_hash: String,
    pub segments: Vec<String>,
    pub checkpoints: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyReport {
    pub ok: bool,
    pub events: u64,
    pub segments: u64,
    pub first_bad_seq: Option<u64>,
    pub error: Option<String>,
}

impl VerifyReport {
    fn pass(events: u64, segments: u64) -> Self {
        Self {
            ok: true,
            events,
            segments,
            first_bad_seq: None,
            error: None,
        }
    }

    fn fail(events: u64, segments: u64, seq: u64, error: impl Into<String>) -> Self {
        Self {
            ok: false,
            events,
            segments,
            first_bad_seq: Some(seq),
            error: Some(error.into()),
        }
    }
}

/// Verify a bundle offline using legacy plaintext segments. New bundles carry
/// encrypted segments and require [`verify_bundle_with_key`].
pub fn verify_bundle(dir: impl AsRef<Path>) -> Result<VerifyReport, AuditError> {
    verify_bundle_inner(dir.as_ref(), None)
}

/// Verify a bundle offline, decrypting encrypted segments with the audit key.
/// Every hash, checkpoint signature and the manifest head are checked; the
/// function never repairs.
pub fn verify_bundle_with_key(
    dir: impl AsRef<Path>,
    key: &AuditKey,
) -> Result<VerifyReport, AuditError> {
    verify_bundle_inner(dir.as_ref(), Some(key))
}

fn verify_bundle_inner(dir: &Path, key: Option<&AuditKey>) -> Result<VerifyReport, AuditError> {
    let manifest: BundleManifest = serde_json::from_slice(&fs::read(dir.join("manifest.json"))?)?;
    if manifest.v != 1 || manifest.format != "lotus-audit-bundle" {
        return Ok(VerifyReport::fail(0, 0, 0, "unsupported bundle manifest"));
    }

    let public_key: PublicKeyFile = serde_json::from_slice(&fs::read(dir.join("pubkey.json"))?)?;
    if public_key.v != 1 || public_key.algorithm != CHECKPOINT_ALGORITHM {
        return Ok(VerifyReport::fail(0, 0, 0, "unsupported public key file"));
    }
    let public_key = hex::decode(&public_key.public_key)
        .map_err(|_| AuditError::Signature("bad public key hex".into()))?;

    let segments = segment_files(dir)?;
    let checkpoints = checkpoint_files(dir)?;
    let segment_names: Vec<String> = segments
        .iter()
        .filter_map(|path| path.file_name())
        .map(|name| name.to_string_lossy().into_owned())
        .collect();
    let checkpoint_names: Vec<String> = checkpoints
        .iter()
        .filter_map(|path| path.file_name())
        .map(|name| name.to_string_lossy().into_owned())
        .collect();
    if segments.len() != manifest.segments.len() || segment_names != manifest.segments {
        return Ok(VerifyReport::fail(
            0,
            segments.len() as u64,
            0,
            "manifest segment list does not match the bundle",
        ));
    }
    if checkpoints.len() != manifest.checkpoints.len() || checkpoint_names != manifest.checkpoints {
        return Ok(VerifyReport::fail(
            0,
            segments.len() as u64,
            0,
            "manifest checkpoint list does not match the bundle",
        ));
    }

    if segments.is_empty() {
        if manifest.head_seq.is_none() && manifest.head_hash == ZERO_HASH {
            return Ok(VerifyReport::pass(0, 0));
        }
        return Ok(VerifyReport::fail(
            0,
            0,
            0,
            "manifest claims a head with no segments",
        ));
    }

    let mut expected_seq = 0u64;
    let mut prev_hash = ZERO_HASH.to_owned();
    let mut events = 0u64;
    let mut verified_segments = 0u64;
    let mut final_head = None;

    for path in &segments {
        let index =
            segment_index(path).ok_or_else(|| AuditError::Bundle("bad segment filename".into()))?;
        let data = fs::read_to_string(path)?;
        let mut segment_first = None;
        let mut segment_last = None;

        for (line_number, line) in data.lines().enumerate() {
            if line.trim().is_empty() {
                return Ok(VerifyReport::fail(
                    events,
                    verified_segments,
                    expected_seq,
                    format!("blank line {} in segment {index}", line_number + 1),
                ));
            }
            let event = match parse_segment_line(key.map(|key| key.encryption_key()), index, line) {
                Ok(event) => event,
                Err(error) => {
                    return Ok(VerifyReport::fail(
                        events,
                        verified_segments,
                        expected_seq,
                        error.to_string(),
                    ));
                }
            };
            if event.seq != expected_seq {
                return Ok(VerifyReport::fail(
                    events,
                    verified_segments,
                    expected_seq,
                    format!("expected seq {expected_seq}, found {}", event.seq),
                ));
            }
            if event.prev_hash != prev_hash {
                return Ok(VerifyReport::fail(
                    events,
                    verified_segments,
                    event.seq,
                    "prev_hash mismatch",
                ));
            }
            segment_first.get_or_insert(event.seq);
            segment_last = Some(event.seq);
            prev_hash = event.hash.clone();
            expected_seq += 1;
            events += 1;
        }

        let (Some(first), Some(last)) = (segment_first, segment_last) else {
            return Ok(VerifyReport::fail(
                events,
                verified_segments,
                expected_seq,
                format!("segment {index} is empty"),
            ));
        };
        verified_segments += 1;

        let checkpoint_path = checkpoint_path(dir, index);
        if !checkpoint_path.exists() {
            return Ok(VerifyReport::fail(
                events,
                verified_segments,
                first,
                format!("segment {index} has no checkpoint"),
            ));
        }
        let checkpoint_file = read_checkpoint(dir, index)?;
        if checkpoint_file.public_key != hex::encode(&public_key) {
            return Ok(VerifyReport::fail(
                events,
                verified_segments,
                first,
                "checkpoint public key does not match the bundle",
            ));
        }
        let checkpoint = checkpoint_file.checkpoint.clone();
        if checkpoint.segment != index || checkpoint.first_seq != first {
            return Ok(VerifyReport::fail(
                events,
                verified_segments,
                first,
                "checkpoint range does not match the segment",
            ));
        }
        if checkpoint.last_seq != last {
            return Ok(VerifyReport::fail(
                events,
                verified_segments,
                last + 1,
                format!(
                    "truncated: checkpoint says seq {}, segment ends at {last}",
                    checkpoint.last_seq
                ),
            ));
        }
        if checkpoint.head_hash != prev_hash {
            return Ok(VerifyReport::fail(
                events,
                verified_segments,
                last,
                "checkpoint head does not match the segment",
            ));
        }

        let canonical = canonical_json(&serde_json::to_value(&checkpoint)?);
        let signature = hex::decode(&checkpoint_file.signature)
            .map_err(|_| AuditError::Signature("bad checkpoint signature hex".into()))?;
        if verify_signature(&public_key, &canonical, &signature).is_err() {
            return Ok(VerifyReport::fail(
                events,
                verified_segments,
                first,
                "checkpoint signature does not verify",
            ));
        }

        final_head = Some((last, prev_hash.clone()));
    }

    let (final_seq, final_hash) = final_head.unwrap_or((0, ZERO_HASH.to_owned()));
    if manifest.head_seq != Some(final_seq) || manifest.head_hash != final_hash {
        return Ok(VerifyReport::fail(
            events,
            verified_segments,
            manifest.head_seq.unwrap_or(final_seq + 1),
            "manifest head does not match the verified chain",
        ));
    }

    Ok(VerifyReport::pass(events, verified_segments))
}

pub(crate) fn segment_path(dir: &Path, index: u64) -> PathBuf {
    dir.join("segments").join(format!("{index:016x}.jsonl"))
}

pub(crate) fn checkpoint_path(dir: &Path, index: u64) -> PathBuf {
    dir.join("checkpoints").join(format!("{index:016x}.json"))
}

pub(crate) fn segment_files(dir: &Path) -> Result<Vec<PathBuf>, AuditError> {
    let mut files = Vec::new();
    let segments = dir.join("segments");
    if !segments.exists() {
        return Ok(files);
    }
    for entry in fs::read_dir(segments)? {
        let path = entry?.path();
        if path.extension().and_then(|value| value.to_str()) == Some("jsonl") {
            files.push(path);
        }
    }
    files.sort();
    Ok(files)
}

pub(crate) fn checkpoint_files(dir: &Path) -> Result<Vec<PathBuf>, AuditError> {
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

pub(crate) fn segment_index(path: &Path) -> Option<u64> {
    path.file_stem()
        .and_then(|value| value.to_str())
        .and_then(|value| u64::from_str_radix(value, 16).ok())
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;
    use crate::audit::chain::{AuditKey, AuditLog, CheckpointFile};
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
        .detail(
            "mode",
            crate::audit::event::DetailValue::String("proxy".into()),
        )
    }

    fn key() -> AuditKey {
        AuditKey::from_seed(&[9u8; 32]).expect("deterministic audit key")
    }

    fn build(
        events: u64,
        max_segment_bytes: u64,
        checkpoint_every: u64,
    ) -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let mut log = AuditLog::create(dir.path().join("log"), key())
            .unwrap()
            .with_limits(max_segment_bytes, checkpoint_every);
        for index in 0..events {
            log.append(input(index)).unwrap();
        }
        let bundle = dir.path().join("bundle");
        log.export_bundle(&bundle).unwrap();
        (dir, bundle)
    }

    fn segment_lines(bundle: &Path) -> Vec<String> {
        let segments = segment_files(bundle).unwrap();
        let data = fs::read_to_string(&segments[0]).unwrap();
        data.lines().map(ToOwned::to_owned).collect()
    }

    fn flip_ciphertext(line: &str) -> String {
        let marker = "\"ct\":\"";
        let start = line.find(marker).expect("ct field") + marker.len();
        let rest = &line[start..];
        let first = rest.chars().next().expect("ciphertext");
        let replacement = if first == 'A' { 'B' } else { 'A' };
        let mut changed = String::with_capacity(line.len());
        changed.push_str(&line[..start]);
        changed.push(replacement);
        changed.push_str(&rest[first.len_utf8()..]);
        changed
    }

    #[test]
    fn bundle_verifies_offline() {
        let (_dir, bundle) = build(100, 64 * 1024 * 1024, 1_000);
        let report = verify_bundle_with_key(&bundle, &key()).unwrap();
        assert!(report.ok, "{report:?}");
        assert_eq!(report.events, 100);
        assert_eq!(report.segments, 1);
    }

    #[test]
    fn detects_a_one_byte_edit() {
        let (_dir, bundle) = build(100, 64 * 1024 * 1024, 1_000);
        let mut lines = segment_lines(&bundle);
        lines[42] = flip_ciphertext(&lines[42]);
        let segments = segment_files(&bundle).unwrap();
        fs::write(&segments[0], lines.join("\n") + "\n").unwrap();

        let report = verify_bundle_with_key(&bundle, &key()).unwrap();
        assert!(!report.ok);
        assert_eq!(report.first_bad_seq, Some(42));
    }

    #[test]
    fn detects_reordering() {
        let (_dir, bundle) = build(100, 64 * 1024 * 1024, 1_000);
        let mut lines = segment_lines(&bundle);
        lines.swap(10, 11);
        let segments = segment_files(&bundle).unwrap();
        fs::write(&segments[0], lines.join("\n") + "\n").unwrap();

        let report = verify_bundle_with_key(&bundle, &key()).unwrap();
        assert!(!report.ok);
        assert_eq!(report.first_bad_seq, Some(10));
    }

    #[test]
    fn detects_truncation_with_a_checkpoint() {
        let (_dir, bundle) = build(100, 64 * 1024 * 1024, 1_000);
        let mut lines = segment_lines(&bundle);
        lines.pop();
        let segments = segment_files(&bundle).unwrap();
        fs::write(&segments[0], lines.join("\n") + "\n").unwrap();

        let report = verify_bundle_with_key(&bundle, &key()).unwrap();
        assert!(!report.ok);
        assert_eq!(report.first_bad_seq, Some(99));
        assert!(report.error.unwrap().contains("truncated"));
    }

    #[test]
    fn detects_checkpoint_signature_tampering() {
        let (_dir, bundle) = build(100, 64 * 1024 * 1024, 1_000);
        let checkpoint_path = checkpoint_files(&bundle).unwrap()[0].clone();
        let mut checkpoint: CheckpointFile =
            serde_json::from_slice(&fs::read(&checkpoint_path).unwrap()).unwrap();
        let mut signature = checkpoint.signature.into_bytes();
        signature[0] = if signature[0] == b'0' { b'1' } else { b'0' };
        checkpoint.signature = String::from_utf8(signature).unwrap();
        fs::write(&checkpoint_path, serde_json::to_vec(&checkpoint).unwrap()).unwrap();

        let report = verify_bundle_with_key(&bundle, &key()).unwrap();
        assert!(!report.ok);
        assert_eq!(report.first_bad_seq, Some(0));
    }

    #[test]
    fn ten_thousand_events_verify_offline() {
        let (_dir, bundle) = build(10_000, 64 * 1024 * 1024, 1_000);
        let report = verify_bundle_with_key(&bundle, &key()).unwrap();
        assert!(report.ok, "{report:?}");
        assert_eq!(report.events, 10_000);
        assert_eq!(report.segments, 10);
    }

    #[test]
    fn multiple_segments_verify() {
        let (_dir, bundle) = build(30, 900, 5);
        let report = verify_bundle_with_key(&bundle, &key()).unwrap();
        assert!(report.ok, "{report:?}");
        assert_eq!(report.events, 30);
        assert!(report.segments > 1);
    }

    #[test]
    fn encrypted_bundle_requires_the_audit_key() {
        let (_dir, bundle) = build(10, 64 * 1024 * 1024, 1_000);
        let report = verify_bundle(&bundle).unwrap();
        assert!(!report.ok);
        assert!(report.error.unwrap().contains("requires the audit key"));
    }

    #[test]
    fn missing_bundle_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        assert!(verify_bundle(dir.path()).is_err());
    }
}
