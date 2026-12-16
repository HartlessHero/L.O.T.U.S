#![no_main]

use libfuzzer_sys::fuzz_target;
use lotus_core::RecoveryKey;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    if let Ok(key) = RecoveryKey::from_phrase(text) {
        let phrase = key.phrase().expect("a parsed phrase re-encodes");
        let again = RecoveryKey::from_phrase(&phrase).expect("an encoded phrase parses");
        assert_eq!(phrase, again.phrase().expect("re-encode"));
    }
});
