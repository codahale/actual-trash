#![no_main]
use actual_trash_fuzz::{Cursor, sync::check_sync};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut input = Cursor::new(data);
    check_sync(std::array::from_fn(|_| input.u8()));
});
