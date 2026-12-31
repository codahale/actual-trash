#![no_main]
use actual_trash_fuzz::store::check_records;
use libfuzzer_sys::fuzz_target;

fuzz_target!(
    init: {
        // Verify the template certificate and frontier before corpus replay.
        check_records(&[15]);
    },
    |data: &[u8]| {
        check_records(&data[..data.len().min(2048)]);
    }
);
