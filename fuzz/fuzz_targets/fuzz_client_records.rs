#![no_main]
use actual_trash_fuzz::store::check_records;
use libfuzzer_sys::fuzz_target;

fuzz_target!(
    init: {
        // Build the template database before timing corpus replay.
        check_records(&[15]);
    },
    |data: &[u8]| {
        check_records(&data[..data.len().min(2048)]);
    }
);
