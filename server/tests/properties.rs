#![forbid(unsafe_code)]

#[path = "../../keys/tests/support/mod.rs"]
pub mod key_events;
#[path = "../../tests/support/proptest.rs"]
mod proptest_config;
#[path = "support/storage.rs"]
mod storage;

use proptest::prelude::*;
use storage::{check_log_storage, check_witness_recovery};

#[test]
fn reopen_at_every_boundary() {
    check_log_storage(&[0, 1, 12, 5, 13, 14, 8, 7, 12, 77, 78, 15].map(|op| op | 128));
    check_witness_recovery(&[0, 33, 1, 10, 66, 2, 2, 3, 1].map(|op| op | 128));
}

proptest! {
    #![proptest_config(proptest_config::proptest_config(16, file!()))]

    #[test]
    fn log_matches_model(ops in prop::collection::vec(any::<u8>(), 1..=10)) {
        check_log_storage(&ops);
    }

    #[test]
    fn resume_pending_round(reopen in any::<u16>(), reverse in any::<bool>(), width in 0..5u8) {
        let (a, b) = if reverse { (14, 13) } else { (13, 14) };
        let mut ops = [0, 1, 12, a, 5, b, 8, 7, 12, a + 64, 15 + 16 * width, b + 64];
        for (i, op) in ops.iter_mut().enumerate() {
            if reopen & (1 << i) != 0 { *op |= 128; }
        }
        check_log_storage(&ops);
    }

    #[test]
    fn witness_matches_model(ops in prop::collection::vec(any::<u8>(), 1..=10)) {
        check_witness_recovery(&ops);
    }
}
