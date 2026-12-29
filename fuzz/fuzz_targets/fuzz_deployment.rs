#![no_main]

use actual_trash_fuzz::{Cursor, provision::check_deployment};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|bytes: &[u8]| {
    let mut input = Cursor::new(&bytes[..bytes.len().min(18)]);
    check_deployment(input.u8(), input.u8(), input.rest());
});
