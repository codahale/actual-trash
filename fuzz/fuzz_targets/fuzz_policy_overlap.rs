#![no_main]
use actual_trash_fuzz::{Cursor, key_events::checkpoints::check_overlap};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|bytes: &[u8]| {
    let mut input = Cursor::new(bytes);
    check_overlap(std::array::from_fn(|_| input.u8()));
});
