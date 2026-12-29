#![no_main]

use actual_trash_fuzz::provision::check_files;
use libfuzzer_sys::fuzz_target;

fuzz_target!(
    init: {
        check_files(2, &[]);
    },
    |bytes: &[u8]| {
        if let Some((&mode, data)) = bytes.split_first() {
            check_files(mode, &data[..data.len().min(2593)]);
        }
    }
);
