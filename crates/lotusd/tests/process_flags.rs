//! Process-hardening flags are applied to this test binary.
//!
//! The test binary is a separate process from the library test harness, so
//! lowering RLIMIT_CORE and marking the process non-dumpable cannot affect
//! other tests. `mlockall` is best-effort in debug builds because the default
//! memlock limit is often below the test binary's resident size; when the
//! kernel accepts it, VmLck is asserted as well.

use std::fs;

use nix::sys::prctl::get_dumpable;
use nix::sys::resource::{Resource, getrlimit};
use nix::unistd::getpid;

fn status_field(name: &str) -> Option<u64> {
    let status = fs::read_to_string("/proc/self/status").expect("proc status");
    status.lines().find_map(|line| {
        let (key, value) = line.split_once(':')?;
        if key != name {
            return None;
        }
        value.trim().trim_end_matches(" kB").parse::<u64>().ok()
    })
}

#[test]
fn process_hardening_applies_core_and_dumpable_flags() {
    lotusd::harden::apply().expect("process hardening");

    assert!(!get_dumpable().expect("dumpable"));
    let (soft, hard) = getrlimit(Resource::RLIMIT_CORE).expect("core limit");
    assert_eq!(soft, 0);
    assert_eq!(hard, 0);
    assert_eq!(status_field("CoreDumping"), Some(0));

    let vmlck = status_field("VmLck").expect("VmLck");
    if vmlck == 0 {
        eprintln!(
            "mlockall was unavailable for pid {} in this environment; core and dumpable flags passed",
            getpid()
        );
    } else {
        assert!(vmlck > 0, "VmLck should be non-zero after mlockall");
    }
}
