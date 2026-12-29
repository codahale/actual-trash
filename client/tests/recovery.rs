#![cfg(feature = "store")]
#![forbid(unsafe_code)]

#[path = "../../keys/tests/support/mod.rs"]
pub mod key_events;
#[path = "support/offline.rs"]
pub mod offline;
#[path = "support/store.rs"]
pub mod store;

use actual_trash_client::{
    KeyUse, Messages, Mode,
    store::{ClientStore, Error},
};
use actual_trash_keys::{
    State,
    client::{Freshness, Reason, Sender},
    leaf_hash,
};
use key_events::{checkpoints::DATA, client::HISTORY, vector::Vector};
use offline::{BODY, FRAME, PEER, signer};
use rusqlite::Connection;
use std::{path::Path, process::Command, sync::Barrier};
use store::{advance, create, pins, replay};
use tempfile::tempdir;
use verified_garbage::hashes::sha512::Sha512;

const RECOVERY: Vector = Vector(include_str!("../../vectors/client-recovery.txt"));

fn reopen(path: &Path) -> ClientStore<'static> {
    ClientStore::open(path, pins()).unwrap()
}

#[test]
fn migrate_and_discard_unusable_partial_tiles() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("client");
    let mut store = create(&path);
    advance(&mut store, 2, 10);
    let mut expected = store.client().unwrap().snapshot().clone();
    let frames = std::mem::take(&mut expected.partial_tile);
    assert!(!frames.is_empty());
    drop(store);

    let db = Connection::open(&path).unwrap();
    db.execute_batch("ALTER TABLE head DROP COLUMN deferred_lag; PRAGMA user_version=4")
        .unwrap();
    drop(db);
    assert_eq!(
        reopen(&path).client().unwrap().snapshot().partial_tile,
        frames
    );
    let db = Connection::open(&path).unwrap();
    db.execute_batch(
        "ALTER TABLE head DROP COLUMN deferred_lag; DROP TABLE partial_tile; PRAGMA user_version=3",
    )
    .unwrap();
    let mut wrong = pins();
    wrong.log.1 = "https://other.test";
    assert!(matches!(
        ClientStore::open(&path, wrong),
        Err(Error::Configuration)
    ));
    let version = || {
        db.query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0))
            .unwrap()
    };
    assert_eq!(version(), 3);
    assert_eq!(reopen(&path).client().unwrap().snapshot(), &expected);
    assert_eq!(version(), 5);

    // A wrong leaf with valid framing, an older width, and oversized data.
    let mut tampered = frames.clone();
    tampered[4] ^= 1;
    for bad in [
        tampered,
        frames[..4 + HISTORY.entries[0].len()].to_vec(),
        vec![0; 40_000],
    ] {
        db.execute("INSERT OR REPLACE INTO partial_tile VALUES(1, ?)", [bad])
            .unwrap();
        assert_eq!(reopen(&path).client().unwrap().snapshot(), &expected);
    }
    let mut store = reopen(&path);
    advance(&mut store, 5, 11);
    let next = store.client().unwrap().snapshot().clone();
    assert!(next.partial_tile.starts_with(&frames));
    drop(store);
    assert_eq!(reopen(&path).client().unwrap().snapshot(), &next);
}

#[cfg(feature = "sync")]
#[tokio::test]
async fn retry_rechecks_the_current_owner_before_connecting() {
    use actual_trash_keys::client::Error as Protocol;
    let dir = tempdir().unwrap();
    let path = dir.path().join("client");
    let mut store = create(&path);
    let id = HISTORY.owner;
    let raw = &key_events::HISTORY[0]; // Competing signing-only registration.
    store.authorize_publish(raw).unwrap();
    let stale = reopen(&path);
    advance(&mut store, 2, 10);
    assert!(matches!(
        stale.submit_pending(&[], id, None).await,
        Err(Error::Stale)
    ));
    assert!(matches!(
        store.submit_pending(&[], id, None).await,
        Err(Error::Protocol(Protocol::Event(
            actual_trash_keys::Error::Conflict
        )))
    ));
    store.import_revoke(&HISTORY.entries[8]).unwrap();
    assert!(matches!(
        store.submit_pending(&[], id, None).await,
        Err(Error::Protocol(Protocol::Revoked))
    ));
    assert_eq!(store.pending_publish(id).unwrap().as_ref(), Some(raw));
}

#[test]
fn reference_restarts() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("client");
    let h = &*HISTORY;
    let mut store = create(&path);
    store.authorize_publish(&h.entries[0]).unwrap();
    for n in [2, 5, 6, 7, 9] {
        let time = u64::MAX - 9 + n as u64;
        let report = advance(&mut store, n, time);
        assert_eq!(report.confirmed.contains(&h.owner), matches!(n, 2 | 6));
        drop(store);
        store = reopen(&path);
        let client = store.client().unwrap();
        let snapshot = client.snapshot();
        assert_eq!(snapshot.frontier.size(), n as u64);
        assert_eq!(
            snapshot.partial_tile,
            h.log
                .event_tile(actual_trash_keys::tlog::EventTile::for_size(n as u64, 0).unwrap())
        );
        assert_eq!(
            snapshot.frontier.roots().as_flattened(),
            RECOVERY.bytes_vec(&format!("frontier_{n}"))
        );
        assert_eq!(
            Sha512::digest(snapshot.checkpoint.as_ref().unwrap()),
            RECOVERY.bytes(&format!("checkpoint_{n}"))
        );
        assert_eq!(snapshot.last_verified_sync_time, Some(time));
        assert_eq!(snapshot.freshness, Some(Freshness::Verified));
        let own = &snapshot.own[&h.owner];
        assert_eq!(
            Sha512::digest(own.active.as_ref().unwrap().as_bytes()),
            RECOVERY.bytes(&format!("active_{n}"))
        );
        let alerts: Vec<_> = own
            .unreviewed
            .iter()
            .flat_map(|(index, hash)| index.to_be_bytes().into_iter().chain(*hash))
            .collect();
        assert_eq!(alerts, RECOVERY.bytes_vec(&format!("alerts_{n}")));
        let hashes = RECOVERY.bytes_vec("authorized");
        let count = if n == 2 { 1 } else { 2 };
        assert_eq!(own.authorized.len(), count);
        for hash in hashes.as_chunks::<64>().0.iter().take(count) {
            assert!(own.authorized.contains(hash));
        }
        let pending = store.pending_publish(h.owner).unwrap();
        assert_eq!(
            pending.as_deref().map(Sha512::digest),
            (n == 5).then(|| RECOVERY.bytes("pending"))
        );
        if n == 2 {
            store.authorize_publish(&h.entries[5]).unwrap();
            store.import_revoke(&h.entries[7]).unwrap();
            drop(store);
            store = reopen(&path);
        } else {
            assert!(client.is_revoked(h.peer));
            assert_eq!(
                snapshot.imported.first().unwrap().as_bytes(),
                &RECOVERY.bytes("imported")
            );
            assert_eq!(snapshot.identities[&h.peer] == State::Revoked, n == 9);
        }
    }
    assert!(store.client().unwrap().is_revoked(h.owner));
    assert_eq!(
        store.review(h.owner, 3).unwrap(),
        Some(leaf_hash(&h.entries[3]))
    );
    drop(store);
    let mut store = reopen(&path);
    assert_eq!(store.review(h.owner, 3).unwrap(), None);
    assert_eq!(
        store.review(h.owner, 6).unwrap(),
        Some(leaf_hash(&h.entries[6]))
    );
    assert!(
        !store.client().unwrap().snapshot().own[&h.owner]
            .authorized
            .contains(&leaf_hash(&h.entries[6]))
    );
}

#[test]
fn offline_messages_after_recovery() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("client");
    let h = &*HISTORY;
    let mut store = ClientStore::create(&path, pins()).unwrap();
    store.register_own(h.peer, None).unwrap();
    store.authorize_publish(&h.entries[1]).unwrap();
    advance(&mut store, 2, 20);
    for revoked in [false, true] {
        drop(store);
        store = reopen(&path);
        let view = Messages::new(
            store.client().unwrap(),
            [h.owner],
            [(h.peer, &*PEER)],
            Mode::Automated,
            21,
            30,
        );
        let mut clear = Vec::new();
        let result = view.decrypt(FRAME.as_slice(), &mut clear);
        if revoked {
            assert!(matches!(result, Err(actual_trash_client::Error::Rejected)));
            assert!(clear.is_empty());
        } else {
            let report = result.unwrap().report;
            assert_eq!(report.receiver, Some((h.peer, KeyUse::Active)));
            assert_eq!(report.status, Sender::Valid);
            assert_eq!(clear, *BODY);
            store.import_revoke(&h.entries[8]).unwrap();
        }
    }
}

#[test]
fn returning_to_the_active_key_still_requires_review_after_restart() {
    use actual_trash_client::Error::Policy;
    use actual_trash_keys::client::Error::OwnStateMismatch;

    let dir = tempdir().unwrap();
    let path = dir.path().join("client");
    let h = &*HISTORY;
    let mut store = create(&path);
    store.authorize_publish(&h.entries[0]).unwrap();
    advance(&mut store, 2, 10);
    advance(&mut store, 7, 11);
    // The unauthorized rotation at 5 has been reversed at 6.
    for index in [3, 5, 6] {
        drop(store);
        store = reopen(&path);
        let view = Messages::new(
            store.client().unwrap(),
            [h.peer],
            [],
            Mode::Interactive,
            12,
            30,
        );
        let mut output = Vec::new();
        assert!(matches!(
            view.sign(signer(), BODY.as_slice()),
            Err(Policy(OwnStateMismatch))
        ));
        assert!(matches!(
            view.encrypt(signer(), &[h.peer], BODY.as_slice(), &mut output),
            Err(Policy(OwnStateMismatch))
        ));
        assert!(output.is_empty());
        assert_eq!(
            store.review(h.owner, index).unwrap(),
            Some(leaf_hash(&h.entries[index as usize]))
        );
    }
    drop(store);
    let store = reopen(&path);
    let view = Messages::new(
        store.client().unwrap(),
        [h.peer],
        [],
        Mode::Interactive,
        12,
        30,
    );
    assert_eq!(
        view.sign(signer(), BODY.as_slice()).unwrap().report.status,
        Sender::Valid
    );
}

#[test]
fn initialization_schema_and_local_pins() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("client");
    assert!(matches!(
        ClientStore::open(&path, pins()),
        Err(Error::Uninitialized)
    ));
    assert!(!path.exists());
    for url in [
        "http://log.test",
        "https://log.test:0",
        "https://log.test:65536",
        "https://bad..host",
        "https://log.test/a b",
    ] {
        for log in [true, false] {
            let mut bad = pins();
            if log {
                bad.log.1 = url;
            } else {
                bad.witnesses[0].1 = url;
            }
            assert!(
                matches!(ClientStore::create(&path, bad), Err(Error::Configuration)),
                "{url}"
            );
            assert!(!path.exists());
        }
    }
    drop(create(&path));
    assert!(matches!(
        ClientStore::create(&path, pins()),
        Err(Error::AlreadyExists)
    ));
    let mut config = pins();
    config.witnesses.reverse();
    ClientStore::open(&path, config).unwrap();
    for change in 0..6 {
        let mut config = pins();
        match change {
            0 => config.log.0 = &DATA.keys[0],
            1 => config.log.1 = "https://replacement.test",
            2 => config.witnesses[0].1 = "https://other.test",
            3 => config.threshold = 0,
            4 => config.log.1 = "https://log.test:443",
            _ => config.witnesses[0].0 = &DATA.log,
        }
        assert!(matches!(
            ClientStore::open(&path, config),
            Err(Error::Configuration)
        ));
    }
    Connection::open(&path)
        .unwrap()
        .execute_batch("PRAGMA user_version=99")
        .unwrap();
    assert!(matches!(
        ClientStore::open(&path, pins()),
        Err(Error::Schema)
    ));
}

#[test]
fn unwitnessed_reopen_has_no_verified_time() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("client");
    let mut config = pins();
    config.threshold = 0;
    let mut store = ClientStore::create(&path, config.clone()).unwrap();
    store
        .ingest(&HISTORY.checkpoints[2], 10, |round| replay(round, 2, 0))
        .unwrap();
    drop(store);
    let store = ClientStore::open(&path, config).unwrap();
    let state = store.client().unwrap().snapshot();
    assert_eq!(
        state.freshness,
        Some(Freshness::NotFresh(Reason::NoWitnesses))
    );
    assert_eq!(state.last_verified_sync_time, None);
}

#[test]
fn malformed_records_and_valid_control() {
    for mode in 0..16 {
        store::check_records(&[mode]);
    }
}

#[test]
fn write_failures_leave_the_previous_snapshot() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("client");
    let h = &*HISTORY;
    let mut store = create(&path);
    let db = Connection::open(&path).unwrap();
    let before = store.client().unwrap().snapshot().clone();
    db.execute_batch(
        "CREATE TRIGGER stop_pending BEFORE UPDATE OF pending ON owners BEGIN SELECT RAISE(ABORT,'test'); END;
         CREATE TRIGGER stop_import BEFORE INSERT ON imported BEGIN SELECT RAISE(IGNORE); END;"
    ).unwrap();
    assert!(matches!(
        store.authorize_publish(&h.entries[0]),
        Err(Error::Sql(_))
    ));
    assert!(matches!(
        store.import_revoke(&h.entries[7]),
        Err(Error::Corrupt)
    ));
    assert_eq!(store.client().unwrap().snapshot(), &before);
    assert_eq!(reopen(&path).client().unwrap().snapshot(), &before);
    db.execute_batch("DROP TRIGGER stop_pending; DROP TRIGGER stop_import;")
        .unwrap();
    store.authorize_publish(&h.entries[0]).unwrap();
    let pending = store.client().unwrap().snapshot().clone();
    // At size 5 the same transaction has staged both identities, a
    // promotion, and a conflicting publication requiring review.
    db.execute_batch(
        "CREATE TRIGGER stop_head BEFORE UPDATE OF checkpoint ON head BEGIN SELECT RAISE(ABORT,'test'); END;"
    ).unwrap();
    assert!(matches!(
        store.ingest(&h.checkpoints[5], 10, |r| replay(r, 5, 3)),
        Err(Error::Sql(_))
    ));
    assert_eq!(store.client().unwrap().snapshot(), &pending);
    assert_eq!(reopen(&path).client().unwrap().snapshot(), &pending);
    db.execute_batch(
        "DROP TRIGGER stop_head;
         CREATE TABLE delayed (id INTEGER REFERENCES head(singleton) DEFERRABLE INITIALLY DEFERRED);
         CREATE TRIGGER stop_commit AFTER UPDATE OF checkpoint ON head BEGIN INSERT INTO delayed VALUES (2); END;"
    ).unwrap();
    assert!(matches!(
        store.ingest(&h.checkpoints[5], 10, |r| replay(r, 5, 3)),
        Err(Error::CommitUnknown(_))
    ));
    assert!(matches!(store.client(), Err(Error::Stale)));
    assert!(matches!(store.review(h.owner, 3), Err(Error::Stale)));
    drop(store);
    db.execute_batch("DROP TRIGGER stop_commit; DROP TABLE delayed;")
        .unwrap();
    let mut store = reopen(&path);
    assert_eq!(store.client().unwrap().snapshot(), &pending);
    assert!(advance(&mut store, 5, 11).confirmed.contains(&h.owner));
    assert!(
        reopen(&path).client().unwrap().snapshot().own[&h.owner]
            .unreviewed
            .contains_key(&3)
    );
}

#[test]
fn concurrent_local_changes_win_over_in_flight_syncs() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("client");
    let h = &*HISTORY;
    let mut first = create(&path);
    advance(&mut first, 5, 10);
    let mut other = reopen(&path);
    let result = first.ingest(&h.checkpoints[6], 11, |round| {
        other.import_revoke(&h.entries[7]).unwrap();
        replay(round, 6, 3)
    });
    assert!(matches!(result, Err(Error::Stale)));
    assert!(matches!(first.client(), Err(Error::Stale)));
    assert!(matches!(first.pending_publish(h.owner), Err(Error::Stale)));
    let mut first = reopen(&path);
    let result = first.ingest(&h.checkpoints[5], 12, |round| {
        assert!(other.review(h.owner, 3).unwrap().is_some());
        replay(round, 5, 3)
    });
    assert!(matches!(result, Err(Error::Stale)));
    let store = reopen(&path);
    let client = store.client().unwrap();
    assert!(client.is_revoked(h.peer));
    assert!(!client.snapshot().own[&h.owner].unreviewed.contains_key(&3));
    assert_eq!(client.snapshot().frontier.size(), 5);
    assert_eq!(client.snapshot().last_verified_sync_time, Some(10));
}

#[test]
fn only_one_competing_sync_commits() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("client");
    drop(create(&path));
    let barrier = Barrier::new(2);
    let run = |n: usize| {
        let mut store = reopen(&path);
        store.ingest(&HISTORY.checkpoints[n], n as u64, |round| {
            let staged = replay(round, n, 3)?;
            barrier.wait();
            Ok(staged)
        })
    };
    let winner = std::thread::scope(|scope| {
        let a = scope.spawn(|| run(2));
        let b = run(5);
        match (a.join().unwrap(), b) {
            (Ok(_), Err(Error::Stale)) => 2,
            (Err(Error::Stale), Ok(_)) => 5,
            pair => panic!("unexpected writer results {pair:?}"),
        }
    });
    let store = reopen(&path);
    let state = store.client().unwrap().snapshot();
    assert_eq!(state.frontier.size(), winner);
    assert_eq!(state.last_verified_sync_time, Some(winner));
    assert_eq!(
        state.own[&HISTORY.owner].unreviewed.contains_key(&3),
        winner == 5
    );
}

#[test]
fn recover_after_process_exit() {
    const DB: &str = "ACTUAL_TRASH_TEST_CLIENT_DB";
    let h = &*HISTORY;
    if let Some(path) = std::env::var_os(DB) {
        let path = Path::new(&path);
        let mut store = reopen(path);
        if store.pending_publish(h.owner).unwrap().is_none() {
            store.authorize_publish(&h.entries[0]).unwrap();
            std::process::exit(73);
        }
        advance(&mut store, 5, 11);
        store.import_revoke(&h.entries[7]).unwrap();
        store.authorize_publish(&h.entries[5]).unwrap();
        let writer = Connection::open(path).unwrap();
        writer
            .execute_batch(
                "PRAGMA cache_size=1;
             BEGIN IMMEDIATE;
             UPDATE head SET checkpoint=NULL, generation=generation+1;
             DELETE FROM identities;
             DELETE FROM imported;
             DELETE FROM alerts;
             DELETE FROM authorized;
             UPDATE owners SET pending=NULL;",
            )
            .unwrap();
        std::process::exit(74);
    }
    let dir = tempdir().unwrap();
    let path = dir.path().join("client");
    drop(create(&path));
    for code in [73, 74] {
        let status = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "recover_after_process_exit"])
            .env(DB, &path)
            .status()
            .unwrap();
        assert_eq!(status.code(), Some(code));
        let store = reopen(&path);
        let event = if code == 73 { 0 } else { 5 };
        assert_eq!(
            store.pending_publish(h.owner).unwrap().as_ref(),
            Some(&h.entries[event])
        );
    }
    let mut store = reopen(&path);
    let client = store.client().unwrap();
    assert_eq!(client.snapshot().frontier.size(), 5);
    assert!(client.is_revoked(h.peer));
    let own = &client.snapshot().own[&h.owner];
    assert_eq!(own.authorized.len(), 2);
    assert_eq!(own.unreviewed[&3], leaf_hash(&h.entries[3]));
    assert!(advance(&mut store, 6, 12).confirmed.contains(&h.owner));
}

#[test]
fn restore_authorizations_before_replay_keeps_unexpected_rotations_visible() {
    let fixtures = Vector(include_str!("../../vectors/authorizations.txt"));
    let dir = tempdir().unwrap();
    let h = &*HISTORY;
    let id = h.owner;
    let mut source = create(&dir.path().join("source"));
    let export =
        |store: &ClientStore<'_>| store.client().unwrap().export_authorizations(id).unwrap();
    assert_eq!(export(&source), fixtures.bytes_vec("empty"));
    source.authorize_publish(&h.entries[0]).unwrap();
    assert_eq!(export(&source), fixtures.bytes_vec("initial"));
    advance(&mut source, 2, 5);
    source.authorize_publish(&h.entries[5]).unwrap();
    let backup = export(&source);
    assert_eq!(backup, fixtures.bytes_vec("both"));

    let path = dir.path().join("restored");
    let mut target = create(&path);
    for name in ["duplicate", "unordered"] {
        assert!(
            target
                .import_authorizations(id, &fixtures.bytes_vec(name))
                .is_err()
        );
    }
    // A failure on the second insert must leave no partial backup.
    let db = Connection::open(&path).unwrap();
    db.execute_batch(
        "CREATE TRIGGER interrupt BEFORE INSERT ON authorized
        WHEN EXISTS (SELECT 1 FROM authorized)
        BEGIN SELECT RAISE(ABORT, 'injected'); END;",
    )
    .unwrap();
    assert!(matches!(
        target.import_authorizations(id, &backup),
        Err(Error::Sql(_))
    ));
    db.execute_batch("DROP TRIGGER interrupt").unwrap();
    assert_eq!(export(&target), fixtures.bytes_vec("empty"));
    drop(target);
    let mut target = reopen(&path);
    assert_eq!(export(&target), fixtures.bytes_vec("empty"));
    assert_eq!(target.import_authorizations(id, &backup).unwrap(), 2);
    assert_eq!(
        target
            .import_authorizations(id, &fixtures.bytes_vec("initial"))
            .unwrap(),
        0
    );
    drop(target);
    let mut target = reopen(&path);
    assert_eq!(export(&target), backup);
    let report = advance(&mut target, 7, 10);
    assert!(report.confirmed.is_empty());
    let owned = &target.client().unwrap().snapshot().own[&id];
    assert!(owned.active.is_none() && owned.pending.is_none());
    assert_eq!(owned.unreviewed.keys().copied().collect::<Vec<_>>(), [3, 6]);
    assert!(matches!(
        target.import_authorizations(id, &backup),
        Err(Error::Protocol(
            actual_trash_keys::client::Error::AlreadyIngested
        ))
    ));
    assert_eq!(
        reopen(&path).client().unwrap().snapshot().own[&id]
            .unreviewed
            .len(),
        2
    );
}
