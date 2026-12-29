#![no_main]

use actual_trash_fuzz::{
    Cursor,
    key_events::{
        checkpoints::DATA,
        client::{HISTORY, check_state},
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
        let chunk = 1 + usize::from(input.u16());
        let ops = input.rest();
        check_state(&ops[..ops.len().min(16)], chunk);
    }
);
