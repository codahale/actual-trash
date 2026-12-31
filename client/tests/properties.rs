#![forbid(unsafe_code)]

#[path = "../../keys/tests/support/mod.rs"]
pub mod key_events;
#[path = "properties/lifecycle.rs"]
mod lifecycle;
#[path = "support/local.rs"]
pub mod local;
#[path = "../../test-support/proptest.rs"]
mod proptest_config;
#[path = "support/store.rs"]
pub mod store;

use proptest::prelude::*;
use proptest_config::proptest_config;

proptest! {
    #![proptest_config(proptest_config(16, file!()))]

    #[test]
    fn stored_records(input in prop::collection::vec(any::<u8>(), 1..128)) {
        store::check_records(&input);
    }

    #[test]
    fn stored_recovery(ops in prop::collection::vec(any::<u8>(), 1..=12)) {
        store::check_recovery(&ops);
    }

    #[test]
    fn local_records(data in prop::collection::vec(any::<u8>(), 1..=256)) {
        local::check_records(&data);
    }

    #[test]
    fn local_lifecycle(ops in prop::collection::vec(any::<u8>(), 1..=12)) {
        local::check_lifecycle(&ops);
    }

    #[test]
    fn client_state(ops in prop::collection::vec(any::<u8>(), 1..=16)) {
        store::check_state(&ops);
    }

    #[test]
    fn authorizations(mode: u8, data in prop::collection::vec(any::<u8>(), 0..=64)) {
        local::check_authorizations(mode, &data);
    }
}
