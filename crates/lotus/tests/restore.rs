use std::fs;
use std::process::Command;

use lotus_core::audit::{ActorType, AuditLog, Decision, EventInput};
use lotus_core::{KdfParams, Store, create_bundle};

#[test]
fn restores_an_encrypted_bundle_with_a_passphrase_file() {
    let dir = tempfile::tempdir().expect("tempdir");
    let data = dir.path().join("data");
    fs::create_dir_all(&data).expect("data");
    let mut store = Store::open(data.join("vault.db")).expect("store");
    let (vault, _recovery) = store
        .initialize_with_recovery(b"passphrase", KdfParams::new(256, 2, 1).unwrap())
        .expect("initialize");
    let audit_key = store.audit_key(&vault).expect("audit key");
    let mut audit = AuditLog::create(data.join("audit"), audit_key).expect("audit");
    audit
        .append(EventInput::new(
            ActorType::System,
            "test",
            "item.create",
            Decision::Allow,
            "req:restore",
        ))
        .expect("event");
    let signing_key = store.audit_key(&vault).expect("signing key");
    let bundle = dir.path().join("bundle");
    create_bundle(&store, &mut audit, &bundle, &signing_key).expect("bundle");
    let passphrase_file = dir.path().join("passphrase");
    fs::write(&passphrase_file, "passphrase\n").expect("passphrase");

    let restored = dir.path().join("restored");
    let output = Command::new(env!("CARGO_BIN_EXE_lotus"))
        .arg("restore")
        .arg("--bundle")
        .arg(&bundle)
        .arg("--data-dir")
        .arg(&restored)
        .arg("--passphrase-file")
        .arg(&passphrase_file)
        .output()
        .expect("run restore");
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let restored_store = Store::open(restored.join("vault.db")).expect("open restored");
    let restored_vault = restored_store
        .unlock(b"passphrase")
        .expect("unlock restored");
    assert_eq!(restored_store.count().expect("count"), 0);
    let audit_key = restored_store
        .audit_key(&restored_vault)
        .expect("audit key");
    let restored_audit = AuditLog::open(restored.join("audit"), audit_key).expect("audit");
    assert_eq!(restored_audit.read_events().expect("events").len(), 1);
}
