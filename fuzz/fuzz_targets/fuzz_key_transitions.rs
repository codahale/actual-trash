#![no_main]

use std::sync::LazyLock;

use actual_trash_fuzz::key_events::{HISTORY, check_history};
use libfuzzer_sys::fuzz_target;

fuzz_target!(
    init: {
        // Allocate shared fixtures before libFuzzer starts counting corpus runs.
        LazyLock::force(&HISTORY);
    },
    |data: &[u8]| {
        // One byte selects one independently signed history step. Bound ML-DSA work.
        check_history(&data[..data.len().min(32)]);
    }
);
