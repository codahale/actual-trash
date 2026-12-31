#![no_main]
use actual_trash_fuzz::admission::{check_recovery, limits};
use libfuzzer_sys::fuzz_target;

fuzz_target!(
    init: {
        check_recovery(limits(1, 1, 10), &[(9, 1), (128, 2), (8, 2), (136, 3), (7, 3)]);
    },
    |data: &[u8]| {
        if let [global, individual, rest @ ..] = data {
            let steps: Vec<_> = rest.as_chunks::<2>().0.iter().take(12).map(|b| (b[0], b[1])).collect();
            check_recovery(limits(*global % 9, *individual % 5, 10), &steps);
        }
    }
);
