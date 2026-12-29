#![no_main]
use actual_trash_fuzz::sync::check_sync;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut input = [0; 9];
    let n = input.len().min(data.len());
    input[..n].copy_from_slice(&data[..n]);
    check_sync(input);
});
