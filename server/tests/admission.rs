//! Atomic quota updates, including stale prechecks and log schema upgrades.
#![forbid(unsafe_code)]

#[path = "../../keys/tests/support/mod.rs"]
pub mod key_events;

use actual_trash_keys::{State, log::admission::Limits};
use actual_trash_server::{Error, LogStore};
use key_events::{
    checkpoints::DATA,
    client::{HISTORY, witness},
    server::policy,
    vector::Vector,
};
use rusqlite::Connection;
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
    let db = create(&path);
    let barrier = Barrier::new(2);
    let submit = |index: usize| {
        let mut writer = open(&path);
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
    assert_eq!(db.frontier().unwrap().size(), 1);
    let loser = usize::from(results[0].is_err());
    let mut db = open(&path);
    let prepared = db.prepare(&HISTORY.entries[loser]).unwrap();
    assert_matches!(
        db.commit_limited(prepared, one(), || 0),
        Err(Error::RateLimited(20))
    );
    db.commit_limited(db.prepare(&HISTORY.entries[loser]).unwrap(), one(), || 20)
        .unwrap();
    assert_eq!(db.frontier().unwrap().size(), 2);
}

#[test]
fn failed_append_rolls_back_both_charges() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("log");
    let mut db = create(&path);
    let sql = Connection::open(&path).unwrap();
    sql.execute_batch(
        "CREATE TRIGGER fail BEFORE UPDATE OF size ON head
                       BEGIN SELECT RAISE(ABORT, 'injected append failure'); END;",
    )
    .unwrap();
    let event = &HISTORY.entries[0];
    assert_matches!(
        db.commit_limited(db.prepare(event).unwrap(), one(), || 1),
        Err(Error::Sql(_))
    );
    sql.execute_batch("DROP TRIGGER fail").unwrap();
    drop(db);
    let mut db = open(&path);
    assert_eq!(db.frontier().unwrap().size(), 0);
    db.commit_limited(db.prepare(event).unwrap(), one(), || 2)
        .unwrap();
    assert_eq!(db.frontier().unwrap().size(), 1);
}

#[test]
fn priority_is_rechecked_under_the_append_lock() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("log");
    let mut db = create(&path);
    let revocation = db.prepare(&HISTORY.entries[8]).unwrap();
    let mut other = open(&path);
    let publication = other.prepare(&HISTORY.entries[0]).unwrap();
    other.commit_limited(publication, one(), || 1).unwrap();
    // The originally absent identity is now active and the ordinary cap is full.
    db.commit_limited(revocation, one(), || panic!("emergency path touched quota"))
        .unwrap();
    assert_eq!(db.identity(HISTORY.owner).unwrap(), Some(State::Revoked));
    assert_eq!(db.frontier().unwrap().size(), 2);
}

#[test]
fn upgrade_preserves_existing_events_and_resumes_with_empty_counters() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("log");
    let mut db = create(&path);
    db.submit(&HISTORY.entries[0]).unwrap();
    db.submit(&HISTORY.entries[1]).unwrap();
    let cp = Vector(include_str!("../../vectors/log-server.txt")).bytes_vec("checkpoint_2");
    db.begin(|_, _| Some(cp[136..4763].try_into().unwrap()))
        .unwrap();
    db.accept(witness(2), &cp[4829..9456]).unwrap();
    db.accept(witness(0), cp.last_chunk::<4627>().unwrap())
        .unwrap();
    let head = db.frontier().unwrap();
    let tile = db.get("/tile/entries/0.p/2").unwrap();
    let state = db.identity(HISTORY.owner).unwrap();
    drop(db);

    let sql = Connection::open(&path).unwrap();
    sql.execute_batch("DROP TABLE admission_id; DROP TABLE admission; PRAGMA user_version = 1;")
        .unwrap();
    drop(sql);
    let mut db = open(&path);
    assert_eq!(db.frontier().unwrap(), head);
    assert_eq!(db.get("/checkpoint").unwrap(), cp);
    assert_eq!(db.get("/tile/entries/0.p/2").unwrap(), tile);
    assert_eq!(db.identity(HISTORY.owner).unwrap(), state);
    db.commit_limited(db.prepare(&HISTORY.entries[5]).unwrap(), one(), || 0)
        .unwrap();
    drop(db);
    let mut db = open(&path);
    let rotation = db.prepare(&HISTORY.entries[6]).unwrap();
    assert_matches!(
        db.commit_limited(rotation, one(), || 1),
        Err(Error::RateLimited(9))
    );
}
