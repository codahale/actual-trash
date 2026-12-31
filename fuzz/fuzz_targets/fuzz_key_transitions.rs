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
        // One byte selects an independently signed occurrence. Check the
        // resulting audit head even when the public binding is unchanged.
        check_history(&data[..data.len().min(32)]);
    }
);
