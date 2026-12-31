#![no_main]
use actual_trash_fuzz::audit::check_replay;
use libfuzzer_sys::fuzz_target;

fuzz_target!(
    init: { check_replay(&[4, 1, 7, 10, 9]); },
    |data: &[u8]| check_replay(&data[..data.len().min(16)])
);
