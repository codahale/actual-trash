#![no_main]

use actual_trash_fuzz::{Cursor, offline::check_message};
use libfuzzer_sys::fuzz_target;

fuzz_target!(
    init: {
        // Initialize fixtures and the staging path before corpus replay.
        check_message([0; 9]);
    },
    |bytes: &[u8]| {
        let mut input = Cursor::new(bytes);
        check_message(std::array::from_fn(|_| input.u8()));
    }
);
