#![no_main]

use actual_trash_fuzz::key_events::server::check_publication;
use libfuzzer_sys::fuzz_target;

fuzz_target!(
    init: {
        check_publication(&[0, 24, 1]);
    },
    |bytes: &[u8]| {
        check_publication(&bytes[..bytes.len().min(16)]);
    }
);
