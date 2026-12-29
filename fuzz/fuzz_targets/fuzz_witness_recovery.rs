#![no_main]

use actual_trash_fuzz::storage::check_witness_recovery;
use libfuzzer_sys::fuzz_target;

fuzz_target!(
    init: {
        check_witness_recovery(&[161, 1]);
    },
    |bytes: &[u8]| {
        check_witness_recovery(&bytes[..bytes.len().min(10)]);
    }
);
