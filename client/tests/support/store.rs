//! Four-file client stores driven by the same operations as a memory-only client.
use crate::key_events::{
    checkpoints::DATA,
    client::{HISTORY, new_client, response, stream, witness},
};
use actual_trash_client::store::{ClientStore, Deployment, Error};
use actual_trash_keys::client::{self, CrossCheck, Ingestion, Reply, Snapshot};
#[path = "../../../test-support/client_store.rs"]
pub mod files;
use files::Fixture;
use std::{path::Path, sync::LazyLock};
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
                    let _block = files::Block::new(&path);
                    std::assert_matches!(
                        store.ingest(cp, now, |r| replay(r, n, replies)),
                        Err(Error::Io(_))
                    );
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

static TEMPLATE: LazyLock<(Fixture, Snapshot)> = LazyLock::new(|| {
    let dir = tempdir().unwrap();
    let path = dir.path().join("client");
    let mut store = create(&path);
    store.authorize_publish(&HISTORY.entries[0]).unwrap();
    advance(&mut store, 2, 10);
    store.authorize_publish(&HISTORY.entries[5]).unwrap();
    advance(&mut store, 5, 11);
    let snapshot = store.client().unwrap().snapshot().clone();
    drop(store);
    (Fixture::read(&path), snapshot)
});

/// Recompute both checksums so malformed records reach the protocol checks.
pub fn check_records(input: &[u8]) {
    let (&op, data) = input.split_first().unwrap_or((&0, &[]));
    let (template, expected) = &*TEMPLATE;
    let mut f = template.clone();
    let dir = tempdir().unwrap();
    let path = dir.path().join("client");
    let value = data
        .iter()
        .take(8)
        .fold(0u64, |acc, b| (acc << 8) | u64::from(*b));
    let change = |bytes: &mut [u8]| {
        let pos = value as usize % bytes.len();
        for (byte, mask) in bytes[pos..].iter_mut().zip(data.iter().copied().chain([1])) {
            *byte ^= mask.max(1);
        }
    };
    let mode = op % 16;
    const SIZE: usize = 5 + 16 + 8;
    const ROOTS: usize = SIZE + 8;
    let end = ROOTS + expected.frontier.roots().as_flattened().len();
    match mode {
        0 => *f.field(1) = data.to_vec(),
        1 => {
            let cp = f.field(1);
            let last = cp.len() - 4627;
            change(if op & 16 == 0 {
                &mut cp[..4763]
            } else {
                &mut cp[last..]
            });
        }
        2 => change(&mut f.view[ROOTS..end]),
        3 => change(&mut f.field(6)[64..]),
        4 => {
            let start = end + 64;
            assert_ne!(f.view[start], 0);
            f.view[start + 1..start + 9].copy_from_slice(&value.max(5).to_be_bytes());
        }
        5 => f.field(8)[64..72].copy_from_slice(&value.max(5).to_be_bytes()),
        6 => f.field(5)[65..67].fill(255),
        7 => f.fields.retain(|(t, _)| *t != 7),
        8 => f.fields.retain(|(t, _)| *t != 3),
        9 => f.field(8)[..64].fill(0),
        10 => f.field(2)[0] = 5,
        11 => f.view[SIZE..ROOTS].copy_from_slice(&value.max(6).to_be_bytes()),
        12..=14 => {
            let field = f.field(6);
            field.truncate(64);
            field.extend_from_slice(match mode {
                12 => &HISTORY.entries[1],
                13 => &HISTORY.entries[0],
                _ => data,
            });
        }
        _ => (),
    }
    f.save(&path);
    let reopened = ClientStore::open(&path, pins());
    if mode == 15 {
        assert_eq!(reopened.unwrap().client().unwrap().snapshot(), expected);
    } else {
        assert!(
            matches!(reopened, Err(Error::Corrupt)),
            "record {mode} {:?}",
            reopened.err()
        );
    }
}
