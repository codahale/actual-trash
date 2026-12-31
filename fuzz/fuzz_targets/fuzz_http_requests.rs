#![no_main]
use actual_trash_fuzz::http::check_request;
use libfuzzer_sys::fuzz_target;

fuzz_target!(
    init: {
        check_request(0, b"0/1");
        check_request(1, b"0/1");
        check_request(6, &[]);
        check_request(7, &[]);
    },
    |bytes: &[u8]| {
        if let Some((&mode, input)) = bytes.split_first() {
            check_request(mode, &input[..input.len().min(16384)]);
        }
    }
);
