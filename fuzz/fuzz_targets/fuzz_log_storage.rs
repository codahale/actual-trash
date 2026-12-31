#![no_main]

use actual_trash_fuzz::storage::check_log_storage;
use libfuzzer_sys::fuzz_target;

fuzz_target!(
    init: {
        // Initialize the certified genesis image, then reopen with an admitted suffix.
        check_log_storage(&[0, 1, 12, 13, 137, 14, 12, 77]);
    },
    |bytes: &[u8]| {
        check_log_storage(&bytes[..bytes.len().min(12)]);
    }
);
