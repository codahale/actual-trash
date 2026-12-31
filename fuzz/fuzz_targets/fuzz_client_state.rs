#![no_main]
use actual_trash_fuzz::store::check_state;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|ops: &[u8]| {
    check_state(&ops[..ops.len().min(16)]);
});
