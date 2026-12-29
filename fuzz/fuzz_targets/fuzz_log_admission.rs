#![no_main]

use actual_trash_fuzz::key_events::server::check_admission;
use libfuzzer_sys::fuzz_target;

fuzz_target!(
    init: {
        check_admission(&[1, 4, 11]);
    },
    |bytes: &[u8]| {
        check_admission(&bytes[..bytes.len().min(16)]);
    }
);
