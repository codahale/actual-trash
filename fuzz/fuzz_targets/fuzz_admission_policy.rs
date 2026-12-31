#![no_main]
use actual_trash_fuzz::admission::{check_policy, limits};
use libfuzzer_sys::fuzz_target;

fuzz_target!(
    init: {
        check_policy(limits(1, 1, 10), [(0, 1), (4, 1), (8, 1), (12, 10), (4, 0)]);
    },
    |data: &[u8]| {
        if let [global, individual, width, rest @ ..] = data {
            // Four identities with two distinct signed events per lane.
            let policy = limits(*global % 9, *individual % 3, 1 + u32::from(*width));
            check_policy(
                policy,
                rest.as_chunks::<9>()
                    .0
                    .iter()
                    .take(16)
                    .map(|b| (b[0], u64::from_le_bytes(b[1..].try_into().unwrap()))),
            );
        }
    }
);
