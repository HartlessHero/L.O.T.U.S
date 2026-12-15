use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};

use lotus_core::{ItemPayload, ItemType, KdfParams, Store};

fn payload() -> ItemPayload {
    ItemPayload {
        name: "crash test".into(),
        username: None,
        url: None,
        notes: None,
        secret: b"a secret written before the kill".to_vec(),
        public_key: None,
        header: None,
        prefix: None,
        canary: false,
        fields: BTreeMap::new(),
    }
}

/// Start a child writer, let it commit a few items, kill it with SIGKILL, then
/// reopen the database and prove that every surviving row decrypts.
#[test]
fn kill_9_during_write_leaves_consistent_db() {
    if std::env::var_os("LOTUS_CRASH_CHILD").is_some() {
        crash_child();
        return;
    }

    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("vault.db");
    let exe = std::env::current_exe().expect("current exe");

    let mut child = Command::new(exe)
        .arg("--exact")
        .arg("kill_9_during_write_leaves_consistent_db")
        .arg("--nocapture")
        .env("LOTUS_CRASH_CHILD", "1")
        .env("LOTUS_CRASH_DB", &path)
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("spawn child");

    {
        let stdout = child.stdout.take().expect("child stdout");
        let mut lines = BufReader::new(stdout).lines();
        let mut ready = 0;
        for line in &mut lines {
            let line = line.expect("read child output");
            if line.contains("READY") {
                ready += 1;
                if ready >= 2 {
                    break;
                }
            }
        }
    }

    child.kill().expect("kill child");
    child.wait().expect("wait child");

    let store = Store::open(&path).expect("reopen database");
    assert!(store.integrity_check().expect("integrity check"));
    assert!(store.count().expect("count") >= 1);

    let vault = store.unlock(b"crash-pass").expect("unlock");
    for item in store.list_items().expect("list items") {
        store.get_item(&vault, &item.id).expect("decrypt item");
    }
}

fn crash_child() {
    let path = std::env::var("LOTUS_CRASH_DB").expect("db path");
    let mut store = Store::open(&path).expect("open child database");
    let vault = store
        .initialize(b"crash-pass", KdfParams::new(256, 2, 1).unwrap())
        .expect("initialize child vault");

    println!("READY");
    std::io::stdout().flush().expect("flush");

    let payload = payload();
    loop {
        store
            .insert_item(&vault, ItemType::Note, &payload)
            .expect("insert item");
        println!("READY");
        std::io::stdout().flush().expect("flush");
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
}
