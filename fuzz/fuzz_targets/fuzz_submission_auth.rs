#![no_main]
use actual_trash_fuzz::http::check_submission_auth;
use libfuzzer_sys::fuzz_target;

fuzz_target!(
    init: {
        // Initialize the shared runtime and lazy event fixtures before replay.
        check_submission_auth(32, &[]);
        check_submission_auth(10, &[]);
    },
    |bytes: &[u8]| {
        if let Some((&mode, input)) = bytes.split_first() {
            check_submission_auth(mode, &input[..input.len().min(96)]);
        }
    }
);
