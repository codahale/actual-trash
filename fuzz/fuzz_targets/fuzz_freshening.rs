#![no_main]

use actual_trash_fuzz::{
    Cursor,
    sync::{check_damage, check_freshening},
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|bytes: &[u8]| {
    let mut input = Cursor::new(bytes);
    if input.bool() {
        let chunk = 1 + usize::from(input.u16());
        check_damage(input.u8(), input.u32() as usize, input.u8(), chunk);
    } else {
        check_freshening(std::array::from_fn(|_| input.u8()));
    }
});
