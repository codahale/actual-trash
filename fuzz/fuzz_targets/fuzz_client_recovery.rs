#![no_main]
use actual_trash_fuzz::store::check_recovery;
use libfuzzer_sys::fuzz_target;

fuzz_target!(
    init: {
        // Initialize both event histories and SQLite before corpus replay.
        check_recovery(&[0x4a, 0x0a, 0x32]);
    },
    |data: &[u8]| {
        check_recovery(&data[..data.len().min(12)]);
    }
);
