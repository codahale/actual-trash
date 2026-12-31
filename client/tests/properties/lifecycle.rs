//! Deterministic interleavings complement the randomized histories.
use crate::{local, store};

#[test]
fn competing_keys_survive_restart_discard_and_recovery() {
    local::check_lifecycle(&[0, 1, 3, 128 + 5, 7, 6, 8, 10, 11, 0, 81, 2]);
}

#[test]
fn lost_and_replaced_pins_preserve_revocations_and_authorizations() {
    store::check_recovery(&[17, 2, 5, 6, 3, 3, 16, 0, 4, 2, 17, 7]);
}

#[test]
fn concurrent_writers_cannot_clear_revocation_or_rebind_contacts() {
    store::check_state(&[32, 48, 36, 35, 34, 38, 48, 32, 35, 131]);
}
