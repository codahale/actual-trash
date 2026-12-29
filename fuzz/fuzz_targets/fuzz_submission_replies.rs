#![no_main]
use actual_trash_fuzz::sync::check_submission;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    check_submission(&data[..data.len().min(512)]);
});
