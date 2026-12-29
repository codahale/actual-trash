#![no_main]

use actual_trash_fuzz::storage::check_log_storage;
use libfuzzer_sys::fuzz_target;

fuzz_target!(
    init: {
        // Initialize both fixture histories and the checkpoint vectors before replay.
        check_log_storage(&[0, 1, 12, 13, 9]);
    },
    |bytes: &[u8]| {
        check_log_storage(&bytes[..bytes.len().min(12)]);
    }
);
