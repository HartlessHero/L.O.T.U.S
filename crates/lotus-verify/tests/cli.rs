use std::fs;
use std::process::Command;

use lotus_core::audit::{ActorType, AuditKey, AuditLog, Decision, EventInput};

#[test]
fn verifies_a_bundle_and_reports_the_first_bad_sequence() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut log = AuditLog::create(
        dir.path().join("log"),
        AuditKey::from_seed(&[3u8; 32]).expect("key"),
    )
    .expect("log");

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
    lines[2] = lines[2].replace("\"allow\"", "\"deny\"");
    fs::write(&segment, lines.join("\n") + "\n").expect("tamper");

    let output = Command::new(env!("CARGO_BIN_EXE_lotus-verify"))
        .arg(&bundle)
        .output()
        .expect("run verifier");
    assert_eq!(output.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("FAILED at seq 2"), "stderr: {stderr}");
}
