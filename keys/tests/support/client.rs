//! Shared client scenarios for vectors, property tests and fuzzing.
use super::{EVENTS, KEYS, checkpoints::DATA, log::Log, vector::Vector};
use actual_trash_keys::{
    Identity,
    checkpoint::WitnessPolicy,
    client::{Client, Error, Freshness, Ingestion, Reason, Reply, Report, Sender},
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

pub fn response(cp: &[u8], i: usize) -> Vec<u8> {
    let offset = 4765 + 4691 * i;
    assert_eq!(&cp[offset..offset + 64], witness(i).as_bytes());
    [&cp[..4763], &cp[offset + 64..offset + 4691]].concat()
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
    let mut round = client.begin(cp).unwrap();
    for i in 0..3 {
        round = round
            .observe(witness(i), Reply::Direct(&response(cp, i)))
            .unwrap();
    }
    let checks = round.checks(None).unwrap();
    assert!(checks.hash_tiles().is_empty());
    let ingest = checks.verify(|_| panic!("unnecessary hash tile")).unwrap();
    stream(ingest, &HISTORY.log, chunk)
        .unwrap()
        .commit(now, |_| true)
        .unwrap()
}

/// Model a stale log cache plus a mixture of direct, missing and cached replies.
/// The three witnesses may each report a different prefix.
pub fn check_freshening(log: u8, replies: [u8; 3], retry: u8, fault: u8, chunk: usize) {
    let h = &*HISTORY;
    let mut client = new_client();
    let initial = usize::from(log % 10);
    let mut round = client.begin(&h.checkpoints[initial]).unwrap();
    let mut sizes = vec![];
    for (i, op) in replies.into_iter().enumerate() {
        let n = usize::from(op % 10);
        let bytes = response(&h.checkpoints[n], i);
        let reply = match (op / 10) % 6 {
            0..=2 => {
                sizes.push(n);
                Reply::Direct(&bytes)
            }
            3 => Reply::Cached,
            4 => Reply::Unavailable,
            _ => Reply::Direct(&bytes[..9000]),
        };
        round = round.observe(witness(i), reply).unwrap();
    }
    let ahead = sizes.iter().any(|&n| n > initial);
    assert_eq!(round.needs_retry(), ahead);
    let retry = (ahead && retry < 10).then_some(usize::from(retry));
    let published = retry.unwrap_or(0).max(initial);
    let agreed = sizes
        .iter()
        .copied()
        .find(|n| sizes.iter().filter(|m| *m == n).count() >= 2);
    let mut target = published.max(agreed.unwrap_or(0));
    let checks = round
        .checks(retry.map(|n| h.checkpoints[n].as_slice()))
        .unwrap();
    let mut ingest = checks.verify(|tile| h.log.hash_tile(tile)).unwrap();
    if fault & 1 != 0 && target > published {
        ingest = ingest.unavailable().unwrap();
        target = initial;
    }
    if fault & 2 != 0 && target > 0 {
        ingest.defer(|_| true).unwrap();
        assert!(client.snapshot().checkpoint.is_none());
        assert_eq!(
            client.snapshot().freshness,
            Some(Freshness::NotFresh(if sizes.iter().any(|&n| n > target) {
                Reason::WitnessLagDeferred
            } else {
                Reason::BudgetDeferred
            }))
        );
        return;
    }
    let ingest = stream(ingest, &h.log, chunk).unwrap();
    if fault & 4 != 0 {
        assert_eq!(ingest.commit(12, |_| false), Err(Error::CommitFailed));
        assert_eq!(client.snapshot(), &Default::default());
        return;
    }
    let report = ingest.commit(12, |_| true).unwrap();
    let status = if sizes.iter().any(|&n| n > target) {
        Freshness::NotFresh(Reason::WitnessLag)
    } else if sizes.len() < 2 {
        Freshness::NotFresh(Reason::WitnessShortfall)
    } else {
        Freshness::Verified
    };
    let state = client.snapshot();
    assert_eq!(state.frontier.size(), target as u64);
    assert_eq!(state.freshness, Some(status));
    assert_eq!(
        state.last_verified_sync_time,
        (status == Freshness::Verified).then_some(12)
    );
    assert_eq!(report.warnings.len(), 3 - sizes.len());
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
                let report = sync(&mut client, n, step as u64, chunk);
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
/// entries, later raw entries, framing and the proof for a promoted target.
pub fn check_damage(mode: u8, position: usize, bit: u8, chunk: usize) {
    let h = &*HISTORY;
    let mut client = new_client();
    client.register_own(h.owner, None);
    client
        .authorize_publish(&h.entries[0], |_, _| true)
        .unwrap();
    sync(&mut client, 1, 1, 8192);
    let before = client.snapshot().clone();
    let mut round = client.begin(&h.checkpoints[1]).unwrap();
    for i in 0..2 {
        round = round
            .observe(witness(i), Reply::Direct(&response(&h.checkpoints[7], i)))
            .unwrap();
    }
    let checks = round.checks(None).unwrap();
    let tiles = checks.hash_tiles();
    assert_eq!(tiles.len(), 1);
    let mut proof = h.log.hash_tile(*tiles.first().unwrap()).unwrap().to_vec();
    let toggle = 1 << (bit % 8);
    if mode == 0 {
        // All siblings are drawn from leaves 1..7.
        proof[64 + position % (6 * 64)] ^= toggle;
        assert!(matches!(
            checks.verify(|_| Some(&proof)),
            Err(Error::Log(actual_trash_keys::tlog::Error::InvalidProof))
        ));
    } else {
        let mut ingest = checks.verify(|_| Some(&proof)).unwrap();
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
                sync.commit(2, |_| {
                    assert!(mode >= 4, "damaged data reached commit");
                    false
                })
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
