#![no_main]

use actual_trash_cli::scenarios::arguments;
use libfuzzer_sys::fuzz_target;

fuzz_target!(
    init: {
        arguments(b"status");
    },
    |bytes: &[u8]| {
        arguments(&bytes[..bytes.len().min(1024)]);
    }
);
