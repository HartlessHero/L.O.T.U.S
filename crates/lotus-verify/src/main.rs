#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::process::ExitCode;

use lotus_core::audit::verify_bundle;

fn main() -> ExitCode {
    let mut args = std::env::args_os().skip(1);
    let Some(path) = args.next().map(PathBuf::from) else {
        eprintln!("usage: lotus-verify <bundle-dir>");
        return ExitCode::from(2);
    };
    if args.next().is_some() {
        eprintln!("usage: lotus-verify <bundle-dir>");
        return ExitCode::from(2);
    }

    match verify_bundle(&path) {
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
