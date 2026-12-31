#![no_main]

use actual_trash_fuzz::admission::check_publication;
use libfuzzer_sys::fuzz_target;

fuzz_target!(
    init: {
        check_publication(&[0, 24, 20, 1, 50, 2]);
    },
    |bytes: &[u8]| {
        check_publication(&bytes[..bytes.len().min(16)]);
    }
);
