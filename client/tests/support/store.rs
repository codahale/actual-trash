//! Real SQLite databases driven by the same operations as a memory-only client.
use crate::key_events::{
    checkpoints::DATA,
    client::{HISTORY, new_client, response, stream, witness},
};
use actual_trash_client::store::{ClientStore, Deployment, Error};
use actual_trash_keys::client::{self, CrossCheck, Ingestion, Reply, Snapshot};
use rusqlite::Connection;
use std::{fs, path::Path, sync::LazyLock};
use tempfile::tempdir;

pub fn pins() -> Deployment<'static> {
    Deployment {
        log: (&DATA.log, "https://log.test"),
        witnesses: DATA
            .keys
            .iter()
            .zip(["https://a.test", "https://b.test", "https://c.test"])
            .collect(),
        threshold: 2,
        faults: 0,
    }
}

pub fn create(path: &Path) -> ClientStore<'static> {
    let mut store = ClientStore::create(path, pins()).unwrap();
    store.register_own(HISTORY.owner, None).unwrap();
    store
}

pub fn replay(
    mut round: CrossCheck<'_>,
    size: usize,
    replies: usize,
) -> Result<Ingestion<'_>, client::Error> {
    for i in 0..replies {
        round = round.observe(
            witness(i),
            Reply::Direct(&response(&HISTORY.checkpoints[size], i)),
        )?;
    }
    stream(round.checks(None)?.verify(|_| None)?, &HISTORY.log, 257)
}

pub fn advance(store: &mut ClientStore<'_>, size: usize, now: u64) -> client::Report {
    store
        .ingest(&HISTORY.checkpoints[size], now, |r| replay(r, size, 3))
        .unwrap()
}

fn protocol(error: Error) -> client::Error {
    match error {
        Error::Protocol(e) => e,
        e => panic!("unexpected storage failure {e:?}"),
    }
}

pub fn check_recovery(ops: &[u8]) {
    let h = &*HISTORY;
    let dir = tempdir().unwrap();
    let path = dir.path().join("client");
    let mut store = create(&path);
    let mut model = new_client();
    model.register_own(h.owner, None);
    let mut pending = None;
    for (step, &op) in ops.iter().enumerate() {
        let action = usize::from(op % 16);
        match action {
            0..=9 => {
                let now = step as u64;
                let n = action.max(model.snapshot().frontier.size() as usize);
                let replies = usize::from((op >> 4) & 3);
                let cp = &h.checkpoints[n];
                if op & 64 != 0 {
                    // Fail the last write, after staging promotions and alerts.
                    let db = Connection::open(&path).unwrap();
                    db.execute_batch(
                        "CREATE TRIGGER stop BEFORE UPDATE OF checkpoint ON head
                        BEGIN SELECT RAISE(ABORT,'test'); END;",
                    )
                    .unwrap();
                    std::assert_matches!(
                        store.ingest(cp, now, |r| replay(r, n, replies)),
                        Err(Error::Sql(_))
                    );
                    db.execute_batch("DROP TRIGGER stop").unwrap();
                } else {
                    let expected = replay(model.begin(cp).unwrap(), n, replies)
                        .unwrap()
                        .commit(now, |_| true)
                        .unwrap();
                    let actual = store.ingest(cp, now, |r| replay(r, n, replies)).unwrap();
                    assert_eq!(actual, expected);
                    if expected.confirmed.contains(&h.owner) {
                        pending = None;
                    }
                }
            }
            10..=12 => {
                let raw = if op & 64 != 0 {
                    // Signing-only alternatives for the same three predecessors.
                    &crate::key_events::HISTORY[[0, 3, 5][action - 10]]
                } else {
                    &h.entries[[0, 5, 6][action - 10]]
                };
                let expected = model.authorize_publish(raw, |_, _| true);
                assert_eq!(store.authorize_publish(raw).map_err(protocol), expected);
                if expected.is_ok() {
                    pending = Some(raw.as_slice());
                }
            }
            13..=14 => {
                let raw = &h.entries[action - 6];
                assert_eq!(
                    store.import_revoke(raw).map_err(protocol),
                    model.import_revoke(raw)
                );
            }
            _ => {
                let index = model.snapshot().own[&h.owner]
                    .unreviewed
                    .keys()
                    .next()
                    .copied()
                    .unwrap_or_default();
                assert_eq!(
                    store.review(h.owner, index).unwrap(),
                    model.review(h.owner, index)
                );
            }
        }
        if op & 128 != 0 || step + 1 == ops.len() {
            drop(store);
            store = ClientStore::open(&path, pins()).unwrap();
        }
        let client = store.client().unwrap();
        assert_eq!(client.snapshot(), model.snapshot());
        assert_eq!(client.contact(h.peer), model.contact(h.peer));
        assert_eq!(
            client.own_state_matches(h.owner),
            model.own_state_matches(h.owner)
        );
        assert_eq!(store.pending_publish(h.owner).unwrap().as_deref(), pending);
    }
}

// Close the last connection before copying this small WAL database.
static TEMPLATE: LazyLock<(Vec<u8>, Snapshot)> = LazyLock::new(|| {
    let dir = tempdir().unwrap();
    let path = dir.path().join("client");
    let mut store = create(&path);
    store.authorize_publish(&HISTORY.entries[0]).unwrap();
    advance(&mut store, 2, 10);
    store.authorize_publish(&HISTORY.entries[5]).unwrap();
    advance(&mut store, 5, 11);
    let snapshot = store.client().unwrap().snapshot().clone();
    drop(store);
    (fs::read(path).unwrap(), snapshot)
});

/// Change logical records through SQLite, keeping the file format intact.
pub fn check_records(input: &[u8]) {
    let (&op, data) = input.split_first().unwrap_or((&0, &[]));
    let (template, expected) = &*TEMPLATE;
    let dir = tempdir().unwrap();
    let path = dir.path().join("client");
    fs::write(&path, template).unwrap();
    let db = Connection::open(&path).unwrap();
    db.execute_batch("PRAGMA ignore_check_constraints=ON; PRAGMA foreign_keys=OFF")
        .unwrap();
    let value = data
        .iter()
        .take(8)
        .fold(0u64, |acc, b| (acc << 8) | u64::from(*b));
    let changed = |sql: &str, bytes: &[u8], range: std::ops::Range<usize>| {
        let mut bytes = bytes.to_vec();
        let pos = range.start + value as usize % range.len();
        for (byte, mask) in bytes[pos..range.end]
            .iter_mut()
            .zip(data.iter().copied().chain([1]))
        {
            *byte ^= mask.max(1);
        }
        db.execute(sql, [bytes]).unwrap()
    };
    let mode = op % 16;
    let count = match mode {
        0 => db.execute("UPDATE head SET checkpoint=?", [data]).unwrap(),
        1 => {
            // Unknown witness IDs can legally be ignored. Mutate signed
            // bytes or a trusted signature, keeping witness IDs intact.
            let cp = expected.checkpoint.as_ref().unwrap();
            let range = if op & 16 == 0 {
                0..4763
            } else {
                cp.len() - 4627..cp.len()
            };
            changed("UPDATE head SET checkpoint=?", cp, range)
        }
        2 => changed(
            "UPDATE head SET roots=?",
            expected.frontier.roots().as_flattened(),
            0..expected.frontier.roots().as_flattened().len(),
        ),
        3 => changed(
            "UPDATE owners SET pending=?",
            &HISTORY.entries[5],
            0..HISTORY.entries[5].len(),
        ),
        4 => db
            .execute("UPDATE identities SET seq=?", [value.max(5).to_be_bytes()])
            .unwrap(),
        5 => db
            .execute("UPDATE alerts SET idx=?", [value.max(5).to_be_bytes()])
            .unwrap(),
        6 => {
            let mut key = data.to_vec();
            key.resize(1568, 0);
            key[..2].fill(255);
            db.execute("UPDATE owners SET active=?", [key]).unwrap()
        }
        7 => db.execute("DELETE FROM authorized", []).unwrap(),
        8 => db.execute("UPDATE head SET verified_at=NULL", []).unwrap(),
        9 => db
            .execute("UPDATE alerts SET owner=zeroblob(64)", [])
            .unwrap(),
        10 => db
            .execute("UPDATE head SET freshness='unwitnessed'", [])
            .unwrap(),
        11 => db
            .execute("UPDATE head SET size=?", [value.max(6).to_be_bytes()])
            .unwrap(),
        12 => db
            .execute("UPDATE owners SET pending=?", [&HISTORY.entries[1]])
            .unwrap(),
        13 => db
            .execute("UPDATE owners SET pending=?", [&HISTORY.entries[0]])
            .unwrap(),
        14 => db.execute("UPDATE owners SET pending=?", [data]).unwrap(),
        _ => 1,
    };
    assert!(count > 0);
    drop(db);
    let reopened = ClientStore::open(&path, pins());
    if mode == 15 {
        assert_eq!(reopened.unwrap().client().unwrap().snapshot(), expected);
    } else {
        assert!(matches!(reopened, Err(Error::Corrupt)), "record {mode}");
    }
}
