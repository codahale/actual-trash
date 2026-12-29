#![no_main]
use actual_trash_fuzz::key_events::audit::check_replay;
use libfuzzer_sys::fuzz_target;

fuzz_target!(
    init: { check_replay(&[1, 12, 4, 11, 13]); },
    |data: &[u8]| check_replay(&data[..data.len().min(16)])
);
