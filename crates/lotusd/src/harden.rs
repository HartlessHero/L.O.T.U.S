//! Process hardening applied before the async runtime starts.
//!
//! Production builds refuse to start when `mlockall` fails. Debug builds only
//! warn, so a developer can run the GUI without raising the memlock limit;
//! release behavior is the contract.

use nix::sys::mman::{MlockAllFlags, mlockall};
use nix::sys::prctl::{get_dumpable, set_dumpable};
use nix::sys::resource::{Resource, setrlimit};

/// Disable core dumps, make the process non-dumpable, then lock all current
/// and future mappings into RAM. The runtime must not have started yet.
pub fn apply() -> Result<(), String> {
    setrlimit(Resource::RLIMIT_CORE, 0, 0)
        .map_err(|error| format!("could not disable core dumps: {error}"))?;
    set_dumpable(false).map_err(|error| format!("could not clear dumpable: {error}"))?;

    match mlockall(MlockAllFlags::MCL_CURRENT | MlockAllFlags::MCL_FUTURE) {
        Ok(()) => {}
        Err(error) if cfg!(debug_assertions) => {
            eprintln!("lotusd: warning: mlockall failed in a debug build: {error}");
        }
        Err(error) => {
            return Err(format!(
                "mlockall failed; raise LimitMEMLOCK or run under the provided unit: {error}"
            ));
        }
    }

    if get_dumpable().map_err(|error| format!("could not read dumpable: {error}"))? {
        return Err("process remained dumpable".into());
    }
    Ok(())
}
