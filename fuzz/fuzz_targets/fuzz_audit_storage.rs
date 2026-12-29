#![no_main]
use actual_trash_fuzz::audit::check_snapshot;
use libfuzzer_sys::fuzz_target;

fuzz_target!(
    init: { check_snapshot([3, 2, 3, 0, 0, 0]); },
    |data: &[u8]| {
        if let Some(&case) = data.first_chunk() {
            check_snapshot(case);
        }
    }
);
