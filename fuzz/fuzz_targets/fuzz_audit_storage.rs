#![no_main]
use actual_trash_fuzz::audit::check_snapshot;
use libfuzzer_sys::fuzz_target;

fuzz_target!(
    init: { check_snapshot([3, 1, 4, 0, 0, 0]); },
    |data: &[u8]| {
        let mut case = [0; 6];
        let n = case.len().min(data.len());
        case[..n].copy_from_slice(&data[..n]);
        check_snapshot(case);
    }
);
