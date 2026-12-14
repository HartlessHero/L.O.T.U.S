#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::process::ExitCode;

use lotus_core::Store;
use lotus_core::audit::{AuditKey, verify_bundle, verify_bundle_with_key};

fn main() -> ExitCode {
    let mut args = std::env::args_os().skip(1);
    let mut path: Option<PathBuf> = None;
    let mut key_file: Option<PathBuf> = None;
    let mut passphrase_file: Option<PathBuf> = None;
    while let Some(arg) = args.next() {
        match arg.to_str() {
            Some("--key-file") => {
                let Some(value) = args.next() else {
                    eprintln!(
                        "usage: lotus-verify <bundle-dir> [--key-file <audit-seed-hex> | --passphrase-file <file>]"
                    );
                    return ExitCode::from(2);
                };
                key_file = Some(PathBuf::from(value));
            }
            Some("--passphrase-file") => {
                let Some(value) = args.next() else {
                    eprintln!(
                        "usage: lotus-verify <bundle-dir> [--key-file <audit-seed-hex> | --passphrase-file <file>]"
                    );
                    return ExitCode::from(2);
                };
                passphrase_file = Some(PathBuf::from(value));
            }
            Some(other) if other.starts_with('-') => {
                eprintln!("unknown argument {other}");
                return ExitCode::from(2);
            }
            _ => {
                if path.replace(PathBuf::from(arg)).is_some() {
                    eprintln!(
                        "usage: lotus-verify <bundle-dir> [--key-file <audit-seed-hex> | --passphrase-file <file>]"
                    );
                    return ExitCode::from(2);
                }
            }
        }
    }
    let Some(path) = path else {
        eprintln!(
            "usage: lotus-verify <bundle-dir> [--key-file <audit-seed-hex> | --passphrase-file <file>]"
        );
        return ExitCode::from(2);
    };

    if key_file.is_some() && passphrase_file.is_some() {
        eprintln!("use either --key-file or --passphrase-file, not both");
        return ExitCode::from(2);
    }

    let audit_key = if let Some(key_file) = key_file {
        let text = match std::fs::read_to_string(&key_file) {
            Ok(text) => text,
            Err(error) => {
                eprintln!("cannot read key file: {error}");
                return ExitCode::from(2);
            }
        };
        let seed = match hex::decode(text.trim()) {
            Ok(seed) => seed,
            Err(error) => {
                eprintln!("key file is not hex: {error}");
                return ExitCode::from(2);
            }
        };
        match AuditKey::from_seed(&seed) {
            Ok(key) => Some(key),
            Err(error) => {
                eprintln!("invalid key file: {error}");
                return ExitCode::from(2);
            }
        }
    } else if let Some(passphrase_file) = passphrase_file {
        let passphrase = match std::fs::read_to_string(&passphrase_file) {
            Ok(passphrase) => passphrase,
            Err(error) => {
                eprintln!("cannot read passphrase file: {error}");
                return ExitCode::from(2);
            }
        };
        let store = match Store::open(path.join("vault.db")) {
            Ok(store) => store,
            Err(error) => {
                eprintln!("cannot open bundle vault: {error}");
                return ExitCode::from(2);
            }
        };
        let vault = match store.unlock(passphrase.trim_end_matches(['\n', '\r']).as_bytes()) {
            Ok(vault) => vault,
            Err(_) => {
                eprintln!("authentication failed");
                return ExitCode::from(2);
            }
        };
        match store.audit_key(&vault) {
            Ok(key) => Some(key),
            Err(error) => {
                eprintln!("cannot derive audit key: {error}");
                return ExitCode::from(2);
            }
        }
    } else {
        None
    };

    let audit_dir = if path.join("audit/manifest.json").is_file() {
        path.join("audit")
    } else {
        path.clone()
    };
    let report = match audit_key.as_ref() {
        Some(key) => verify_bundle_with_key(&audit_dir, key),
        None => verify_bundle(&audit_dir),
    };
    match report {
        Ok(report) if report.ok => {
            println!(
                "ok: {} events in {} segment(s), head seq {}",
                report.events,
                report.segments,
                report.events.saturating_sub(1)
            );
            ExitCode::SUCCESS
        }
        Ok(report) => {
            eprintln!(
                "FAILED at seq {}: {}",
                report
                    .first_bad_seq
                    .map(|seq| seq.to_string())
                    .unwrap_or_else(|| "?".into()),
                report.error.unwrap_or_else(|| "verification failed".into())
            );
            ExitCode::from(1)
        }
        Err(error) => {
            eprintln!("FAILED: {error}");
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn version_is_not_empty() {
        assert!(!env!("CARGO_PKG_VERSION").is_empty());
    }
}
