#![no_main]
use actual_trash_fuzz::http::check_reply;
use libfuzzer_sys::fuzz_target;

fuzz_target!(
    init: {
        check_reply(4, &[]);
        check_reply(132, &[]);
    },
    |bytes: &[u8]| {
        if let Some((&mode, input)) = bytes.split_first() {
            check_reply(mode, &input[..input.len().min(4636)]);
        }
    }
);
