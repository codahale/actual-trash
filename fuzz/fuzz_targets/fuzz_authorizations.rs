#![no_main]
use actual_trash_fuzz::key_events::client::check_authorizations;
use libfuzzer_sys::fuzz_target;

fuzz_target!(
    init: { check_authorizations(0, &[]); },
    |bytes: &[u8]| {
        if let Some((&mode, data)) = bytes.split_first() {
            check_authorizations(mode, &data[..data.len().min(64)]);
        }
    }
);
