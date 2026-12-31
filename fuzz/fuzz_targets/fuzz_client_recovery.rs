#![no_main]
use actual_trash_fuzz::store::check_recovery;
use libfuzzer_sys::fuzz_target;

fuzz_target!(
    init: {
        // Start with a saved pin, then lose and restore it.
        check_recovery(&[1, 2, 3, 1]);
    },
    |data: &[u8]| {
        check_recovery(&data[..data.len().min(12)]);
    }
);
