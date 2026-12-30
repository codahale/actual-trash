//! Atomic quota updates, including stale prechecks and interrupted writes.
#![forbid(unsafe_code)]

#[path = "../../keys/tests/support/mod.rs"]
pub mod key_events;

use actual_trash_keys::{State, log::admission::Limits};
use actual_trash_server::{Error, LogStore};
use key_events::{checkpoints::DATA, client::HISTORY, server::policy};

use std::{assert_matches, num::NonZeroU32, path::Path, sync::Barrier, thread};

fn create(path: &Path) -> LogStore<'static> {
    LogStore::create(path, &DATA.log, policy()).unwrap()
}

fn open(path: &Path) -> LogStore<'static> {
    LogStore::open(path, &DATA.log, policy()).unwrap()
}

fn one() -> Limits {
    Limits {
        publications: NonZeroU32::new(1),
        per_identity: NonZeroU32::new(1),
        window_seconds: NonZeroU32::new(10).unwrap(),
    }
}

#[test]
fn competing_writers_share_the_last_slot() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("log");
    let store = create(&path);
    let barrier = Barrier::new(2);
    let submit = |index: usize| {
        let mut writer = store.clone();
        let prepared = writer.prepare(&HISTORY.entries[index]).unwrap();
        barrier.wait();
        writer.commit_limited(prepared, one(), || 10)
    };
    let results = thread::scope(|scope| {
        let other = scope.spawn(|| submit(0));
        [submit(1), other.join().unwrap()]
    });
    assert_eq!(results.iter().filter(|r| r.is_ok()).count(), 1);
    assert_eq!(
        results
            .iter()
            .filter(|r| matches!(r, Err(Error::RateLimited(10))))
            .count(),
        1
    );
    assert_eq!(store.frontier().unwrap().size(), 1);
    let loser = usize::from(results[0].is_err());
    drop(store);
    let mut store = open(&path);
    let prepared = store.prepare(&HISTORY.entries[loser]).unwrap();
    assert_matches!(
        store.commit_limited(prepared, one(), || 0),
        Err(Error::RateLimited(20))
    );
    store
        .commit_limited(
            store.prepare(&HISTORY.entries[loser]).unwrap(),
            one(),
            || 20,
        )
        .unwrap();
    assert_eq!(store.frontier().unwrap().size(), 2);
}

#[test]
fn failed_append_rolls_back_both_charges() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("log");
    let mut store = create(&path);
    let event = &HISTORY.entries[0];
    let mut journal = std::fs::read(&path).unwrap();
    journal.push(0); // A changed file length blocks the write.
    std::fs::write(&path, journal).unwrap();
    assert_matches!(
        store.commit_limited(store.prepare(event).unwrap(), one(), || 1),
        Err(Error::JournalCommit(_))
    );
    assert_matches!(store.submit(event), Err(Error::JournalStopped));
    drop(store);
    let mut store = open(&path);
    assert_eq!(store.frontier().unwrap().size(), 0);
    store
        .commit_limited(store.prepare(event).unwrap(), one(), || 2)
        .unwrap();
    assert_eq!(store.frontier().unwrap().size(), 1);
}

#[test]
fn priority_is_rechecked_under_the_append_lock() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("log");
    let mut store = create(&path);
    let revocation = store.prepare(&HISTORY.entries[8]).unwrap();
    let mut other = store.clone();
    let publication = other.prepare(&HISTORY.entries[0]).unwrap();
    other.commit_limited(publication, one(), || 1).unwrap();
    // The originally absent identity is now active and the ordinary cap is full.
    store
        .commit_limited(revocation, one(), || panic!("emergency path touched quota"))
        .unwrap();
    assert_eq!(store.identity(HISTORY.owner).unwrap(), Some(State::Revoked));
    assert_eq!(store.frontier().unwrap().size(), 2);
}

#[test]
fn disabled_limits_and_emergency_revocations_leave_the_window_unchanged() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("log");
    let mut store = create(&path);
    let first = store.prepare(&HISTORY.entries[0]).unwrap();
    store.commit_limited(first, one(), || 10).unwrap();
    store.submit(&HISTORY.entries[1]).unwrap();
    let revoke = store.prepare(&HISTORY.entries[7]).unwrap();
    store.commit_limited(revoke, one(), || panic!()).unwrap();
    drop(store);
    let mut store = open(&path);
    let rotation = store.prepare(&HISTORY.entries[5]).unwrap();
    assert_matches!(
        store.commit_limited(rotation, one(), || 1),
        Err(Error::RateLimited(19))
    );
}
