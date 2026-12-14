use std::fs;
use std::process::Command;

use lotus_core::audit::{ActorType, AuditKey, AuditLog, Decision, EventInput};
use lotus_core::{KdfParams, Store, create_bundle};

#[test]
fn verifies_a_bundle_and_reports_the_first_bad_sequence() {
    let dir = tempfile::tempdir().expect("tempdir");
    let seed = [3u8; 32];
    let mut log = AuditLog::create(
        dir.path().join("log"),
        AuditKey::from_seed(&seed).expect("key"),
    )
    .expect("log");
    let key_file = dir.path().join("audit-key.hex");
    fs::write(&key_file, hex::encode(seed)).expect("key file");

    for index in 0..5u64 {
        log.append(
            EventInput::new(
                ActorType::Agent,
                "example-agent",
                "item.reveal",
                Decision::Allow,
                format!("req:{index:06}"),
            )
            .target(format!("item:{index:04}"))
            .reason("policy:research-read"),
        )
        .expect("append");
    }
    let bundle = log
        .export_bundle(dir.path().join("bundle"))
        .expect("export");

    let output = Command::new(env!("CARGO_BIN_EXE_lotus-verify"))
        .arg(&bundle)
        .arg("--key-file")
        .arg(&key_file)
        .output()
        .expect("run verifier");
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains("ok: 5 events"));

    let segment = fs::read_dir(bundle.join("segments"))
        .expect("segments")
        .next()
        .expect("one segment")
        .expect("entry")
        .path();
    let mut lines: Vec<String> = fs::read_to_string(&segment)
        .expect("read segment")
        .lines()
        .map(ToOwned::to_owned)
        .collect();
    lines[2] = flip_ciphertext(&lines[2]);
    fs::write(&segment, lines.join("\n") + "\n").expect("tamper");

    let output = Command::new(env!("CARGO_BIN_EXE_lotus-verify"))
        .arg(&bundle)
        .arg("--key-file")
        .arg(&key_file)
        .output()
        .expect("run verifier");
    assert_eq!(output.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("FAILED at seq 2"), "stderr: {stderr}");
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
fn verifies_an_encrypted_backup_with_a_passphrase_file() {
    let dir = tempfile::tempdir().expect("tempdir");
    let data = dir.path().join("data");
    fs::create_dir_all(&data).expect("data");
    let mut store = Store::open(data.join("vault.db")).expect("store");
    let (vault, _recovery) = store
        .initialize_with_recovery(b"passphrase", KdfParams::new(256, 2, 1).unwrap())
        .expect("initialize");
    let audit_key = store.audit_key(&vault).expect("audit key");
    let mut log = AuditLog::create(data.join("audit"), audit_key).expect("log");
    for index in 0..3u64 {
        log.append(EventInput::new(
            ActorType::System,
            "test",
            "item.create",
            Decision::Allow,
            format!("req:{index:06}"),
        ))
        .expect("append");
    }
    let signing_key = store.audit_key(&vault).expect("signing key");
    let bundle = dir.path().join("bundle");
    create_bundle(&store, &mut log, &bundle, &signing_key).expect("bundle");
    let passphrase_file = dir.path().join("passphrase");
    fs::write(&passphrase_file, "passphrase\n").expect("passphrase file");

    let output = Command::new(env!("CARGO_BIN_EXE_lotus-verify"))
        .arg(&bundle)
        .arg("--passphrase-file")
        .arg(&passphrase_file)
        .output()
        .expect("run verifier");
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains("ok: 3 events"));
}
