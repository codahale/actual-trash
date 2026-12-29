#![no_main]
use actual_trash_fuzz::admission::{check_policy, limits};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let [global, individual, width, rest @ ..] = data {
        let policy = limits(*global, *individual, 1 + u32::from(*width));
        check_policy(
            policy,
            rest.as_chunks::<9>()
                .0
                .iter()
                .take(16)
                .map(|b| (b[0], u64::from_le_bytes(b[1..].try_into().unwrap()))),
        );
    }
});
