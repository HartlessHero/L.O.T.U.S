#![no_main]

use libfuzzer_sys::fuzz_target;
use lotus_core::Envelope;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    if let Ok(envelope) = Envelope::parse(text) {
        let encoded = envelope.encode();
        let reparsed = Envelope::parse(&encoded).expect("an encoded envelope must parse");
        assert_eq!(envelope, reparsed);
    }
});
