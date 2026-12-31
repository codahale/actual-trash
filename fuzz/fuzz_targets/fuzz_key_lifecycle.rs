#![no_main]

use actual_trash_fuzz::local::check_lifecycle;
use libfuzzer_sys::fuzz_target;

fuzz_target!(
    init: {
        check_lifecycle(&[0, 1, 5, 8]);
    },
    |data: &[u8]| {
        check_lifecycle(&data[..data.len().min(12)]);
    }
);
