//! Shared client scenarios for vectors, property tests and fuzzing.
use super::{EVENTS, KEYS, checkpoints::DATA, log::Log, vector::Vector};
use actual_trash_keys::{
    Identity,
    checkpoint::WitnessPolicy,
    client::{Client, Error, Freshness, Ingestion, Reason, Report, Sender},
};
use std::sync::LazyLock;

pub const CLIENT: Vector = Vector(include_str!("../../../vectors/client.txt"));
pub const END: usize = 9;

pub struct History {
    pub log: Log,
    pub entries: Vec<Vec<u8>>,
    pub checkpoints: Vec<Vec<u8>>,
    pub owner: Identity,
    pub peer: Identity,
    pub fork: Vec<u8>,
}

pub static HISTORY: LazyLock<History> = LazyLock::new(|| {
    let entries = vec![
        EVENTS.bytes_vec("initial"),
        CLIENT.bytes_vec("peer_publish"),
        EVENTS.bytes_vec("initial"),
        EVENTS.bytes_vec("wrong_previous"),
        vec![255],
        EVENTS.bytes_vec("rotate"),
        EVENTS.bytes_vec("reuse"),
        CLIENT.bytes_vec("peer_revoke"),
        EVENTS.bytes_vec("revoke"),
    ];
    let mut log = Log::default();
    for raw in &entries {
        log.append(raw);
    }
    History {
        entries,
        log,
        owner: Identity::from_bytes(KEYS.bytes("id")),
        peer: Identity::from_bytes(CLIENT.bytes("peer_id")),
        checkpoints: (0..=END)
            .map(|i| CLIENT.bytes_vec(&format!("checkpoint_{i}")))
            .collect(),
        fork: CLIENT.bytes_vec("checkpoint_fork"),
    }
});

pub fn new_client() -> Client<'static> {
    Client::new(&DATA.log, WitnessPolicy::new(&DATA.keys, 2, 0).unwrap())
}

pub fn witness(i: usize) -> Identity {
    Identity::from(&DATA.keys[i])
}

pub fn stream<'a>(
    mut ingest: Ingestion<'a>,
    log: &Log,
    chunk: usize,
) -> Result<Ingestion<'a>, Error> {
    while let Some(tile) = ingest.next_tile() {
        for fragment in log.event_tile(tile).chunks(chunk) {
            ingest.feed(fragment)?;
        }
        ingest = ingest.finish_tile()?;
    }
    Ok(ingest)
}

pub fn sync(client: &mut Client<'_>, size: usize, now: u64, chunk: usize) -> Report {
    let cp = &HISTORY.checkpoints[size];
    let ingest = client.begin(cp, || Some(now)).unwrap();
    stream(ingest, &HISTORY.log, chunk)
        .unwrap()
        .commit(|| Some(now), |_| true)
        .unwrap()
}

/// Model independent initial and commit clock readings, including future
/// signatures, expiry, clock failure and rollback. All three times equal 1.
pub fn check_freshening(log: u8, clocks: [u8; 3], delta: u8, fault: u8, chunk: usize) {
    let h = &*HISTORY;
    let mut client = new_client();
    let target = usize::from(log % 10);
    let start = (clocks[0] & 1 == 0).then_some(u64::from(clocks[1]) * 6);
    let end = (clocks[0] & 2 == 0).then_some(u64::from(clocks[2]) * 6 + u64::from(delta));
    let ingest = client.begin(&h.checkpoints[target], || start).unwrap();
    if fault & 1 != 0 && target != 0 {
        ingest.defer(|_| true).unwrap();
        assert_eq!(
            client.snapshot().freshness,
            Some(Freshness::NotFresh(Reason::BudgetDeferred))
        );
        assert!(client.snapshot().checkpoint.is_none());
        return;
    }
    let ingest = stream(ingest, &h.log, chunk).unwrap();
    if fault & 2 != 0 {
        assert_eq!(ingest.commit(|| end, |_| false), Err(Error::CommitFailed));
        assert_eq!(client.snapshot(), &Default::default());
        return;
    }
    ingest.commit(|| end, |_| true).unwrap();
    let status = match (start, end) {
        (Some(a), Some(b)) if b >= a => {
            if (1..=301).contains(&b) {
                Freshness::Verified
            } else {
                Freshness::NotFresh(Reason::StaleCheckpoint)
            }
        }
        _ => Freshness::NotFresh(Reason::ClockError),
    };
    let state = client.snapshot();
    assert_eq!(state.frontier.size(), target as u64);
    assert_eq!(state.freshness, Some(status));
    assert_eq!(
        state.last_verified_sync_time,
        (status == Freshness::Verified).then_some(1)
    );
    let sender = if target >= 8 {
        Sender::Revoked
    } else if status == Freshness::Verified {
        Sender::Valid
    } else {
        Sender::Unchecked
    };
    assert_eq!(client.resolve_sender(h.peer), sender);
}

/// A table-driven model of local actions interleaved with incremental replay.
/// Leaf indices are independent of the implementation's transition code.
pub fn check_state(ops: &[u8], chunk: usize) {
    let h = &*HISTORY;
    let mut client = new_client();
    client.register_own(h.owner, None);
    let mut size = 0;
    let mut synced = false;
    let mut imported = false;
    let mut authorized = [false; END];
    let mut alerts = std::collections::BTreeSet::new();
    let mut pending = None;
    let mut active = None;
    let current = |size| match size {
        1..=5 => Some(0),
        6 => Some(5),
        7..=8 => Some(6),
        _ => None,
    };
    for (step, op) in ops.iter().enumerate() {
        match op % 16 {
            n @ 0..=9 => {
                let n = usize::from(n).max(size);
                let report = sync(&mut client, n, step as u64 + 1, chunk);
                let invalid: Vec<_> = (size..n)
                    .filter(|i| (2..=4).contains(i))
                    .map(|i| i as u64)
                    .collect();
                assert_eq!(report.invalid_entries, invalid);
                for i in [0, 2, 3, 5, 6] {
                    let original = if i == 2 { 0 } else { i };
                    if (size..n).contains(&i) && !authorized[original] {
                        alerts.insert(i as u64);
                    }
                }
                if pending.is_some() && current(n) == pending {
                    active = pending.take();
                    assert!(report.confirmed.contains(&h.owner));
                } else {
                    assert!(report.confirmed.is_empty());
                }
                size = n;
                synced = true;
            }
            n @ 10..=12 => {
                let i = [0, 5, 6][usize::from(n - 10)];
                let allowed = match i {
                    0 => size == 0,
                    5 => (1..=5).contains(&size),
                    _ => size == 6,
                };
                let result = client.authorize_publish(&h.entries[i], |_, _| true);
                assert_eq!(result.is_ok(), allowed);
                if allowed {
                    authorized[i] = true;
                    pending = Some(i);
                }
            }
            13 => {
                client.import_revoke(&h.entries[7]).unwrap();
                imported = true;
            }
            14 => {
                if let Some(index) = alerts.pop_first() {
                    assert!(client.review(h.owner, index).is_some());
                }
            }
            _ => {
                client = Client::restore(
                    &DATA.log,
                    WitnessPolicy::new(&DATA.keys, 2, 0).unwrap(),
                    client.snapshot().clone(),
                )
                .unwrap();
            }
        }
        let own = &client.snapshot().own[&h.owner];
        assert!(own.unreviewed.keys().copied().eq(alerts.iter().copied()));
        assert_eq!(
            own.authorized.len(),
            authorized.iter().filter(|&&v| v).count()
        );
        assert_eq!(
            own.pending.as_ref().map(|p| p.leaf_hash),
            pending.map(|i| actual_trash_keys::leaf_hash(&h.entries[i]))
        );
        let key = |leaf| match leaf {
            Some(6) => Some(0),
            other => other,
        };
        assert_eq!(
            client.own_state_matches(h.owner),
            size != 9 && alerts.is_empty() && key(current(size)) == key(active)
        );
        let expected = if imported || size >= 8 {
            Sender::Revoked
        } else if synced {
            Sender::Valid
        } else {
            Sender::Unchecked
        };
        assert_eq!(client.resolve_sender(h.peer), expected);
    }
}

/// Verify atomicity against a known prefix, including changes in skipped
/// entries, later raw entries, framing and signed observation times.
pub fn check_damage(mode: u8, position: usize, bit: u8, chunk: usize) {
    let h = &*HISTORY;
    let mut client = new_client();
    client.register_own(h.owner, None);
    client
        .authorize_publish(&h.entries[0], |_, _| true)
        .unwrap();
    sync(&mut client, 1, 1, 8192);
    let before = client.snapshot().clone();
    let toggle = 1 << (bit % 8);
    if mode == 0 {
        let mut cp = h.checkpoints[7].clone();
        cp[4765 + 64 + position % 8] ^= toggle;
        assert!(matches!(
            client.begin(&cp, || Some(2)),
            Err(Error::Checkpoint(
                actual_trash_keys::checkpoint::Error::InvalidWitnessSignature
            ))
        ));
    } else {
        let mut ingest = client.begin(&h.checkpoints[7], || Some(2)).unwrap();
        let mut bytes = h.log.event_tile(ingest.next_tile().unwrap());
        let offset = position % bytes.len();
        match mode {
            1 => bytes[offset] ^= toggle,
            2 => bytes.truncate(offset),
            3 => bytes.push(toggle),
            _ => {}
        }
        let result = bytes
            .chunks(chunk)
            .try_for_each(|part| ingest.feed(part))
            .and_then(|_| ingest.finish_tile())
            .and_then(|sync| {
                sync.commit(
                    || Some(2),
                    |_| {
                        assert!(mode >= 4, "damaged data reached commit");
                        false
                    },
                )
            });
        if mode >= 4 {
            assert_eq!(result, Err(Error::CommitFailed));
        } else {
            assert!(result.is_err());
        }
    }
    assert_eq!(client.snapshot(), &before);
}

/// Generate an authorization set from the input, round-trip it, then
/// exercise binding, corruption and failed durable commits.
pub fn check_authorizations(mode: u8, data: &[u8]) {
    use actual_trash_keys::client::{OwnIdentity, Snapshot};
    use std::collections::BTreeSet;
    use verified_garbage::hashes::sha512::Sha512;

    let id = HISTORY.owner;
    let records: BTreeSet<_> = data.iter().map(|&b| [b; 64]).collect();
    let mut snapshot = Snapshot::default();
    snapshot.own.insert(
        id,
        OwnIdentity {
            authorized: records.clone(),
            ..Default::default()
        },
    );
    let source = Client::restore(&DATA.log, super::server::policy(), snapshot).unwrap();
    let mut backup = source.export_authorizations(id).unwrap();
    let mut target = new_client();
    target.register_own(id, None);
    let before = target.snapshot().clone();
    let action = mode & 7;
    match action {
        1 => {
            backup.pop();
        }
        2 => backup.push(mode),
        3..=5 => {
            // Recompute the checksum, leaving only the binding/version wrong.
            let at = [0, 5, 69][usize::from(action - 3)];
            backup[at] ^= 1;
            let len = backup.len() - 64;
            let checksum = Sha512::digest(&backup[..len]);
            backup[len..].copy_from_slice(&checksum);
        }
        6 => {
            let at = usize::from(mode >> 3) % backup.len();
            let end = backup.len() - 1;
            backup[end - at] ^= 1;
        }
        _ => (),
    }
    let result = target.import_authorizations(id, &backup, |leaves| {
        std::assert_matches!(action, 0 | 7);
        assert!(leaves.iter().copied().eq(records.iter().copied()));
        action != 7
    });
    if (1..=6).contains(&action) {
        assert_eq!(result, Err(Error::InvalidBackup));
        assert_eq!(target.snapshot(), &before);
    } else if action == 7 && !records.is_empty() {
        assert_eq!(result, Err(Error::CommitFailed));
        assert_eq!(target.snapshot(), &before);
    } else {
        assert_eq!(result.unwrap(), records.len());
        assert_eq!(source.snapshot(), target.snapshot());
        assert_eq!(
            target.import_authorizations(id, &backup, |_| panic!("duplicate insertion")),
            Ok(0)
        );
    }
}
