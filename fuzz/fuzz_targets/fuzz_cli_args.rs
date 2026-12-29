#![no_main]

use actual_trash_cli::scenarios::{arguments, token_selector};
use libfuzzer_sys::fuzz_target;

fuzz_target!(
    init: {
        arguments(b"status");
    },
    |bytes: &[u8]| {
        arguments(&bytes[..bytes.len().min(1024)]);
        if let &[a, b, c, d, slot, flags] = bytes {
            let serial = u32::from_le_bytes([a, b, c, d]);
            token_selector(serial, (flags & 1 != 0).then_some(slot), flags & 2 != 0);
        }
    }
);
