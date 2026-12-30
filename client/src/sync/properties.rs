use super::scenarios::{check_submission, check_sync};
use proptest::prelude::*;

#[path = "../../../test-support/proptest.rs"]
mod config;

proptest! {
    #![proptest_config(config::proptest_config(32, file!()))]

    #[test]
    fn sync_transcripts(input: [u8; 9]) {
        check_sync(input);
    }

    #[test]
    fn submission_replies(input in prop::collection::vec(any::<u8>(), 0..512)) {
        check_submission(&input);
    }
}

#[test]
fn sync_failure_boundaries() {
    // Missing clock, rollback, exact expiry boundary and expiry during replay.
    for (start, end) in [(0, 2), (3, 2), (3, 3), (3, 4)] {
        for fault in 0..20 {
            for control in [2, 6] {
                check_sync([1, start, end, 7, 5, 0, fault, control, 33]);
            }
        }
    }
    for status in 0..10 {
        for control in [0, 1, 2, 5, 8, 16, 32] {
            check_submission(&[control, status]);
        }
    }
}
