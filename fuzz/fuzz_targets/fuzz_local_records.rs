#![no_main]

use actual_trash_fuzz::local::check_records;
use libfuzzer_sys::fuzz_target;

fuzz_target!(
    init: {
        check_records(&[11]);
    },
    |data: &[u8]| {
        check_records(&data[..data.len().min(256)]);
    }
);
