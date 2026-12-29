#![no_main]

use actual_trash_cli::scenarios::config;
use libfuzzer_sys::fuzz_target;

fuzz_target!(
    init: {
        config(b"status");
    },
    |bytes: &[u8]| {
        config(&bytes[..bytes.len().min(4096)]);
    }
);
