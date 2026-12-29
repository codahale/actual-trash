#![no_main]

use actual_trash_fuzz::{
    Cursor,
    key_events::{
        checkpoints::DATA,
        client::{HISTORY, check_damage, check_freshening},
    },
};
use libfuzzer_sys::fuzz_target;
use std::sync::LazyLock;

fuzz_target!(
    init: {
        LazyLock::force(&DATA);
        LazyLock::force(&HISTORY);
    },
    |bytes: &[u8]| {
        let mut input = Cursor::new(bytes);
        let damage = input.bool();
        let chunk = 1 + usize::from(input.u16());
        if damage {
            check_damage(input.u8() % 5, input.u32() as usize, input.u8(), chunk);
        } else {
            check_freshening(input.u8(), [input.u8(), input.u8(), input.u8()],
                input.u8(), input.u8(), chunk);
        }
    }
);
