//! Admission under concurrent publication, exact retries and independent
//! revocation limits, including recovery of counters after a restart.
#![forbid(unsafe_code)]

#[path = "support/admission.rs"]
pub mod admission;
#[path = "../../keys/tests/support/mod.rs"]
pub mod key_events;
#[path = "support/storage.rs"]
pub mod storage;

use actual_trash_keys::{Event, VerifiedEvent};
use actual_trash_server::{
    Error,
    storage::log::{Limits, Log},
};
use admission::limits;
use key_events::{CLIENT, HISTORY, REVOKE};
use std::{assert_matches, fs, sync::Barrier, thread};
use storage::config;

fn verified(bytes: &[u8]) -> VerifiedEvent<'_> {
    Event::parse(bytes).unwrap().verify().unwrap()
}

#[test]
fn competing_writers_share_the_last_slot() {
    let dir = tempfile::tempdir().unwrap();
    let config = config(dir.path());
    config.initialize().unwrap();
    let log = Log::open(config.clone()).unwrap();
    let one = limits(1, 1, 10);
    let barrier = Barrier::new(2);
    let submit = |index: usize| {
        let event = verified(&HISTORY[index]);
        barrier.wait();
        log.admit(&event, one, 10)
    };
    let results = thread::scope(|scope| {
        let other = scope.spawn(|| submit(0));
        [submit(1), other.join().unwrap()]
    });
    assert_eq!(results.iter().filter(|r| matches!(r, Ok(0))).count(), 1);
    assert_eq!(
        results
            .iter()
            .filter(|r| matches!(r, Err(Error::RateLimited(10))))
            .count(),
        1
    );
    let loser = usize::from(results[0].is_err());
    drop(log);
    let log = Log::open(config.clone()).unwrap();
    assert_eq!(
        log.admit(&verified(&HISTORY[1 - loser]), one, 0).unwrap(),
        0
    );
    assert_matches!(
        log.admit(&verified(&HISTORY[loser]), one, 0),
        Err(Error::RateLimited(20))
    );
    assert_eq!(log.admit(&verified(&HISTORY[loser]), one, 20).unwrap(), 1);
    drop(log);
    assert_eq!(config.audit(None).unwrap().admitted, 2);
}

#[test]
fn failed_admission_does_not_charge_either_limit() {
    let dir = tempfile::tempdir().unwrap();
    let config = config(dir.path());
    config.initialize().unwrap();
    let log = Log::open(config.clone()).unwrap();
    let event = verified(&HISTORY[0]);
    let one = limits(1, 1, 10);
    let saved = fs::read(&config.independent).unwrap();
    fs::write(&config.independent, &saved[1..]).unwrap();
    assert_matches!(log.admit(&event, one, 1), Err(Error::Corrupt));
    fs::write(&config.independent, saved).unwrap();
    assert_matches!(log.admit(&event, one, 1), Err(Error::Rollback));
    drop(log);
    let log = Log::open(config).unwrap();
    assert_eq!(log.admit(&event, one, 2).unwrap(), 0);
}

#[test]
fn revocations_use_reserved_capacity_before_and_after_publication() {
    let dir = tempfile::tempdir().unwrap();
    let config = config(dir.path());
    config.initialize().unwrap();
    let log = Log::open(config.clone()).unwrap();
    let one = limits(1, 1, 10);
    let peer = CLIENT.bytes_vec("peer_revoke");
    let first = verified(&peer);
    let second = verified(&HISTORY[REVOKE]);
    assert_eq!(log.admit(&first, one, 1).unwrap(), 0);
    assert_eq!(log.admit(&verified(&HISTORY[1]), one, 1).unwrap(), 1);
    assert_matches!(log.admit(&second, one, 1), Err(Error::RateLimited(9)));
    assert_eq!(log.admit(&first, one, 1).unwrap(), 0);
    drop(log);
    let log = Log::open(config).unwrap();
    assert_matches!(log.admit(&second, one, 9), Err(Error::RateLimited(1)));
    assert_eq!(log.admit(&second, one, 10).unwrap(), 2);
    // The next valid publication remains admissible after revocation.
    assert_eq!(log.admit(&verified(&HISTORY[4]), one, 10).unwrap(), 3);
}

#[test]
fn disabled_limits_and_revocations_leave_publication_window_unchanged() {
    let dir = tempfile::tempdir().unwrap();
    let config = config(dir.path());
    config.initialize().unwrap();
    let log = Log::open(config.clone()).unwrap();
    let one = limits(1, 1, 10);
    log.admit(&verified(&HISTORY[0]), one, 10).unwrap();
    log.admit(&verified(&HISTORY[1]), Limits::default(), 100)
        .unwrap();
    log.admit(&verified(&HISTORY[REVOKE]), one, 100).unwrap();
    drop(log);
    let log = Log::open(config).unwrap();
    assert_matches!(
        log.admit(&verified(&HISTORY[4]), one, 1),
        Err(Error::RateLimited(19))
    );
}

#[test]
fn admission_and_publication_regressions() {
    admission::check_admission(&[0, 1, 64, 34, 11, 4, 31, 128, 129]);
    admission::check_publication(&[0, 24, 4, 9, 16, 20, 3, 1, 50, 2, 24, 28]);
    admission::check_policy(
        limits(2, 1, 10),
        [(0, 1), (8, 1), (1, 2), (6, 2), (4, u64::MAX), (12, 0)],
    );
    admission::check_recovery(limits(1, 1, 10), &[(9, 1), (128, 2), (8, 2)]);
}
