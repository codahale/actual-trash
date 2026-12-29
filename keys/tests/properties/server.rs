use super::proptest_config;
use super::support::{
    HISTORY, REVOKE,
    checkpoints::{DATA, VECTORS},
    client::witness,
    log::{Log, UniformLog},
    server::{Journal, Store, check_admission, check_publication, policy},
};
use actual_trash_keys::{
    Error as EventError, State,
    checkpoint::{self, Signature, WitnessPolicy},
    log::{Error, Publication, Publisher, Read, Submission, Tile},
    tlog::{self, Frontier},
};
use proptest::prelude::*;

proptest! {
    #![proptest_config(proptest_config(64, file!()))]

    #[test]
    fn audit_replay(ops in prop::collection::vec(
        prop_oneof![3 => 0..16u8, 1 => any::<u8>()], 0..=16
    )) {
        super::support::audit::check_replay(&ops);
    }

    #[test]
    fn admission_transactions(ops in prop::collection::vec(any::<u8>(), 1..=16)) {
        check_admission(&ops);
    }

    #[test]
    fn publication_recovery(ops in prop::collection::vec(any::<u8>(), 1..=16)) {
        check_publication(&ops);
    }

    #[test]
    fn competing_transitions(first in prop::sample::select(vec![3usize, 4, REVOKE]),
        second in prop::sample::select(vec![3usize, 4, REVOKE]), fail_first in any::<bool>()) {
        let mut store = Store::default();
        store.submit(&HISTORY[1]).unwrap();
        let a = Submission::prepare(&HISTORY[first], |id| store.identities.get(&id)).unwrap();
        let b = Submission::prepare(&HISTORY[second], |id| store.identities.get(&id)).unwrap();
        let id = b.identity();
        let result = store.commit(a, !fail_first);
        prop_assert_eq!(result, if fail_first { Err(Error::CommitFailed) } else { Ok(()) });
        let result = store.commit(b, true);
        // A Revoke remains valid across a concurrent rotation or retirement.
        let succeeds = fail_first || (second == REVOKE && first != REVOKE);
        prop_assert_eq!(result, if succeeds { Ok(()) } else { Err(Error::Event(EventError::Conflict)) });
        prop_assert_eq!(store.frontier.size(), 1 + u64::from(!fail_first) + u64::from(succeeds));
        let winner = if succeeds { second } else { first };
        match &store.identities[&id] {
            State::Revoked => prop_assert_eq!(winner, REVOKE),
            State::Active { leaf_hash, .. } => prop_assert_eq!(*leaf_hash, tlog::leaf_hash(&HISTORY[winner])),
        }
    }

    #[test]
    fn append_emits_every_completed_level(height in 0u32..64, prefix in 1u64..=255) {
        let next = (prefix | 1) << height;
        let mut frontier = UniformLog::default().frontier(next - 1);
        let event = Submission::prepare(&HISTORY[1], |_| None).unwrap();
        event.commit(&mut frontier, None, |old, write| {
            assert_eq!(old.size(), next - 1);
            assert_eq!(write.tile.index(), (next - 1) / 256);
            assert_eq!(write.tile.width(), ((next - 1) % 256 + 1) as usize);
            assert_eq!(write.hashes.len(), 1 + (height / 8) as usize);
            for (level, (tile, _)) in write.hashes.iter().enumerate() {
                let last = (next >> (8 * level)) - 1;
                assert_eq!(tile.level(), level as u64);
                assert_eq!(tile.index(), last / 256);
                assert_eq!(tile.width(), (last % 256 + 1) as usize);
            }
            true
        }).unwrap();
        prop_assert_eq!(frontier.size(), next);
    }

    #[test]
    fn tile_reads_match_available_prefixes(
        size in any::<u64>(), level in 0u64..=8,
        index in prop_oneof![Just(0u64), any::<u64>(), 0u64..256],
        width in 1usize..=256, entries in any::<bool>(),
    ) {
        let level = if entries { 0 } else { level };
        let part = if entries { "entries".into() } else { level.to_string() };
        let suffix = if width == 256 { String::new() } else { format!(".p/{width}") };
        let path = format!("/tile/{part}/{index}{suffix}");
        let count = (size as u128) >> (8 * level);
        let available = count.saturating_sub(index as u128 * 256).min(256) as usize;
        let read = Read::parse(&path, size);
        if width > available {
            prop_assert_eq!(read, Err(Error::NotFound));
        } else {
            let Read::Prefix { tile, width: wanted } = read.unwrap() else { unreachable!() };
            prop_assert_eq!(wanted, width);
            prop_assert_eq!(Read::parse(&tile.path(), size), Ok(Read::Prefix { tile, width: available }));
            match tile {
                Tile::Events(t) => {
                    prop_assert!(entries);
                    prop_assert_eq!((t.index(), t.width()), (index, available));
                }
                Tile::Hash(t) => {
                    prop_assert!(!entries);
                    prop_assert_eq!((t.level(), t.index(), t.width()), (level, index, available));
                }
            }
        }
    }

    #[test]
    fn immutable_after_growth(width in 1usize..256, growth in 0u64..=513) {
        let mut log = Log::default();
        log.grow_to(width as u64 + growth);
        let size = log.frontier.size();
        let publisher = Journal::default().recover();
        for kind in ["0", "entries"] {
            let path = format!("/tile/{kind}/0.p/{width}");
            let Read::Prefix { tile: original, .. } = Read::parse(&path, width as u64).unwrap() else { unreachable!() };
            prop_assert_eq!(original.path(), path.as_str());
            let plan = Read::parse(&path, size).unwrap();
            let Read::Prefix { tile, .. } = plan else { unreachable!() };
            let (current, expected) = match tile {
                Tile::Events(t) => (log.event_tile(t), log.event_tile(tlog::EventTile::for_size(width as u64, 0).unwrap())),
                Tile::Hash(t) => (log.hash_tile(t).unwrap().to_vec(), log.hash_tile(tlog::HashTile::for_size(width as u64, 0, 0).unwrap()).unwrap().to_vec()),
            };
            let served = plan.serve(&publisher, |_| Some(&current)).unwrap();
            prop_assert_eq!(served, expected);
            prop_assert_eq!(plan.serve(&publisher, |_| Some(&current[1..])), Err(Error::Log(tlog::Error::InvalidTile)));
            prop_assert_eq!(plan.serve(&publisher, |_| None), Err(Error::Log(tlog::Error::InvalidTile)));
            let full = Read::parse(&format!("/tile/{kind}/0"), size);
            prop_assert_eq!(full.is_ok(), size >= 256);
        }
    }

    #[test]
    fn checkpoint_monotonicity(sizes in prop::collection::vec(0usize..4, 1..=12),
        failures in any::<u16>()) {
        let mut journal = Journal::default();
        let mut published = None;
        for (i, size) in sizes.into_iter().enumerate() {
            let mut log = Log::default();
            log.grow_to(size as u64);
            let mut publisher = Publisher::restore(&DATA.log, WitnessPolicy::new([], 0, 0).unwrap(), journal.snapshot()).unwrap();
            let result = publisher.begin(&log.frontier);
            if published.is_some_and(|n| size < n) {
                prop_assert_eq!(result.err(), Some(Error::Checkpoint(checkpoint::Error::Rollback)));
            } else if published == Some(size) {
                prop_assert_eq!(result.err(), Some(Error::NoGrowth));
            } else {
                let sig = VECTORS.bytes(&format!("log_{size}"));
                let fail = (failures >> i) & 1 == 1;
                let committed = result.unwrap().commit(&sig, |a,b| !fail && journal.replace(a,b));
                if fail {
                    prop_assert_eq!(committed, Err(Error::CommitFailed));
                } else {
                    prop_assert_eq!(committed, Ok(true));
                    published = Some(size);
                }
            }
            prop_assert_eq!(publisher.snapshot(), journal.snapshot());
            prop_assert_eq!(publisher.pending(), None);
            let served = journal.published.as_ref().map(|bytes| DATA.verify(bytes, 0, 0).unwrap().tree_size() as usize);
            prop_assert_eq!(served, published);
        }
    }
}

#[test]
fn path_syntax_and_overflow() {
    for path in [
        "/tile/0/01",
        "/tile/01/0",
        "/tile/0/-1",
        "/tile/+1/0",
        "/tile/0/",
        "/tile/entries/1 ",
        "/tile/entries/0.p/0",
        "/tile/entries/0.p/256",
        "/tile/0/0.p/01",
        "/tile/0/0.p/1/",
        "/tile/0/0.p/1?x",
        "/tile/0/0.p/",
        "/tile/0/18446744073709551616",
        "/tile/18446744073709551616/0",
        "/tile/9/0.p/999",
        "/tile/0/%31",
        "/tile/0/０",
    ] {
        assert_eq!(
            Read::parse(path, u64::MAX),
            Err(Error::MalformedPath),
            "{path}"
        );
    }
    for path in [
        "/tile/8/0",
        "/tile/18446744073709551615/0",
        "/tile/0/18446744073709551615",
        "/tile/entries/18446744073709551615",
        "/tile/7/0",
    ] {
        assert_eq!(Read::parse(path, u64::MAX), Err(Error::NotFound));
    }
    assert!(Read::parse("/tile/7/0.p/255", u64::MAX).is_ok());
    let mut full = UniformLog::default().frontier(u64::MAX);
    let event = Submission::prepare(&HISTORY[0], |_| None).unwrap();
    assert_eq!(
        event.commit(&mut full, None, |_, _| panic!("cannot persist overflow")),
        Err(Error::Log(tlog::Error::TreeFull))
    );
}

#[test]
fn stale_append_and_publication_writers_cannot_replace_committed_state() {
    let mut store = Store::default();
    let mut stale = Frontier::default();
    let event = Submission::prepare(&HISTORY[0], |_| None).unwrap();
    store.submit(&HISTORY[1]).unwrap();
    let result = event.commit(&mut stale, None, |a, b| store.replace(a, b));
    assert_eq!(result, Err(Error::CommitFailed));
    assert_eq!(stale.size(), 0);
    assert_eq!(store.frontier.size(), 1);

    let mut log = Log::default();
    log.grow_to(3);
    let mut journal = Journal::default();
    let mut first = journal.recover();
    let mut second = journal.recover();
    let sig: Signature = VECTORS.bytes("log_3");
    first
        .begin(&log.frontier)
        .unwrap()
        .commit(&sig, |a, b| journal.replace(a, b))
        .unwrap();
    assert_eq!(
        second
            .begin(&log.frontier)
            .unwrap()
            .commit(&sig, |a, b| journal.replace(a, b)),
        Err(Error::CommitFailed)
    );
    assert_eq!(
        second.request(witness(0), None, |_| None),
        Err(Error::NoPendingRound)
    );
    second = journal.recover();
    let reply = |i| VECTORS.bytes_vec(&format!("w{i}_3"));
    first
        .accept(witness(0), &reply(0), |a, b| journal.replace(a, b))
        .unwrap();
    assert_eq!(
        second.accept(witness(1), &reply(1), |a, b| journal.replace(a, b)),
        Err(Error::CommitFailed)
    );
    // The durable store committed before its acknowledgement was lost.
    assert_eq!(
        first.accept(witness(1), &reply(1), |a, b| {
            assert!(journal.replace(a, b));
            false
        }),
        Err(Error::CommitFailed)
    );
    assert!(first.snapshot().published.is_none());
    assert!(journal.recover().snapshot().published.is_some());
}

#[test]
fn recovery_checks_signatures_threshold_and_order() {
    fn recover(
        published: Option<&[u8]>,
        pending: Option<&[u8]>,
    ) -> Result<Publisher<'static>, Error> {
        Publisher::restore(&DATA.log, policy(), Publication { published, pending })
    }
    let mut partial = DATA.checkpoint[..4765 + 4691].to_vec();
    partial[4763..4765].copy_from_slice(&1u16.to_be_bytes());
    assert!(recover(None, Some(&partial)).is_ok());
    assert_eq!(
        recover(Some(&partial), None).err(),
        Some(Error::InvalidPublication)
    );
    assert_eq!(
        recover(None, Some(&DATA.checkpoint)).err(),
        Some(Error::InvalidPublication)
    );
    assert_eq!(
        recover(Some(&DATA.checkpoint), Some(&partial)).err(),
        Some(Error::NoGrowth)
    );
    for i in [0, 136, 4765, partial.len() - 1] {
        let mut corrupt = partial.clone();
        corrupt[i] ^= 1;
        assert!(recover(None, Some(&corrupt)).is_err());
    }
    let mut old = DATA.request(0, 2)[9..].to_vec();
    old.extend_from_slice(&[0; 2]);
    assert_eq!(
        recover(Some(&DATA.checkpoint), Some(&old)).err(),
        Some(Error::Checkpoint(checkpoint::Error::Rollback))
    );
    let mut fork = VECTORS.bytes_vec("body_fork");
    fork.extend_from_slice(&VECTORS.bytes_vec("log_fork"));
    fork.extend_from_slice(&[0; 2]);
    assert_eq!(
        recover(Some(&DATA.checkpoint), Some(&fork)).err(),
        Some(Error::Checkpoint(checkpoint::Error::Equivocation))
    );
}

#[test]
fn invalid_signatures_and_incomplete_proofs_leave_the_round_intact() {
    let mut log = Log::default();
    log.grow_to(3);
    let mut journal = Journal::default();
    let mut publisher = Publisher::new(&DATA.log, policy());
    let bad = VECTORS.bytes("log_2");
    let attempt = publisher.begin(&log.frontier).unwrap();
    assert_eq!(
        attempt.commit(&bad, |_, _| panic!("invalid log signature reached storage")),
        Err(Error::Checkpoint(checkpoint::Error::InvalidLogSignature))
    );
    assert_eq!(publisher.snapshot(), Publication::default());
    let valid = VECTORS.bytes("log_3");
    publisher
        .begin(&log.frontier)
        .unwrap()
        .commit(&valid, |a, b| journal.replace(a, b))
        .unwrap();
    let stale = 2u64.to_be_bytes();
    for wrong in [&stale[..7], &[0; 9]] {
        let result = publisher.request(witness(0), Some(wrong), |_| {
            panic!("invalid retry read a tile")
        });
        assert_eq!(result, Err(Error::Checkpoint(checkpoint::Error::Malformed)));
    }
    for tile in [None, Some(&[0; 1][..])] {
        assert_eq!(
            publisher.request(witness(0), Some(&stale), |_| tile),
            Err(Error::Log(tlog::Error::InvalidTile))
        );
    }
    let sig = VECTORS.bytes_vec("w0_3");
    for (i, reply, error) in [
        (0, &sig[..sig.len() - 1], checkpoint::Error::Malformed),
        (
            1,
            sig.as_slice(),
            checkpoint::Error::InvalidWitnessSignature,
        ),
        (
            0,
            DATA.signatures[2].as_slice(),
            checkpoint::Error::InvalidWitnessSignature,
        ),
    ] {
        let result = publisher.accept(witness(i), reply, |_, _| {
            panic!("invalid reply reached storage")
        });
        assert_eq!(result, Err(Error::Checkpoint(error)));
    }
    assert_eq!(publisher.snapshot(), journal.snapshot());
    assert_eq!(publisher.outstanding().count(), 3);
    assert_eq!(
        publisher
            .request(witness(0), Some(&stale), |tile| log.hash_tile(tile))
            .unwrap(),
        VECTORS.bytes_vec("cosign_2_3")
    );
}

#[test]
fn full_paths_serve_only_complete_tiles() {
    let mut log = Log::default();
    let publisher = Journal::default().recover();
    for size in [255, 256, 257] {
        log.grow_to(size);
        for kind in ["entries", "0"] {
            let path = format!("/tile/{kind}/0");
            let plan = Read::parse(&path, size);
            if size < 256 {
                assert_eq!(plan, Err(Error::NotFound));
                continue;
            }
            let plan = plan.unwrap();
            let Read::Prefix { tile, width } = plan else {
                unreachable!()
            };
            assert_eq!(width, 256);
            let bytes = match tile {
                Tile::Events(t) => log.event_tile(t),
                Tile::Hash(t) => log.hash_tile(t).unwrap().to_vec(),
            };
            assert_eq!(plan.serve(&publisher, |_| Some(&bytes)).unwrap(), bytes);
            assert_eq!(
                plan.serve(&publisher, |_| Some(&bytes[..bytes.len() - 1])),
                Err(Error::Log(tlog::Error::InvalidTile))
            );
        }
    }
}
