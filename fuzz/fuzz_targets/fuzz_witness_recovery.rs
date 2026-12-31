#![no_main]

use actual_trash_fuzz::storage::check_witness_recovery;
use libfuzzer_sys::fuzz_target;

fuzz_target!(
    init: {
        // Persist a certified base despite a failed advance, then repair a torn reply.
        check_witness_recovery(&[171, 3, 199]);
    },
    |bytes: &[u8]| {
        check_witness_recovery(&bytes[..bytes.len().min(10)]);
    }
);
