#![no_main]

use libfuzzer_sys::fuzz_target;
use lotus_core::AuditEvent;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    if let Ok(event) = AuditEvent::parse_line(text) {
        let line = event.to_line().expect("a parsed event serializes");
        let line = String::from_utf8(line).expect("canonical JSON is UTF-8");
        let again = AuditEvent::parse_line(&line).expect("an emitted line parses");
        assert_eq!(event, again);
    }
});
