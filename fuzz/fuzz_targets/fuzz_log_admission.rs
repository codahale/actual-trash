#![no_main]

use actual_trash_fuzz::admission::check_admission;
use libfuzzer_sys::fuzz_target;

fuzz_target!(
    init: {
        check_admission(&[0, 1, 4, 11, 66, 32, 16, 128]);
    },
    |bytes: &[u8]| {
        check_admission(&bytes[..bytes.len().min(16)]);
    }
);
