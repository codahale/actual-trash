#![no_main]

use actual_trash_fuzz::{Cursor, offline::check_signature};
use libfuzzer_sys::fuzz_target;

fuzz_target!(
    init: {
        // Initialize fixtures and the staging path before corpus replay.
        check_signature([0, 4, 1, 0, 0, 0, 0, 0, 0]);
    },
    |bytes: &[u8]| {
        let mut input = Cursor::new(bytes);
        check_signature(std::array::from_fn(|_| input.u8()));
    }
);
