use super::{
    proptest_config,
    support::{checkpoints::DATA, client::*},
};
use actual_trash_keys::{
    checkpoint::{self, WitnessPolicy},
    client::{Client, Contact, Error, Freshness, Reason, Sender},
    tlog,
};
use proptest::prelude::*;
use std::assert_matches;

proptest! {
    #![proptest_config(proptest_config(64, file!()))]
    #[test]
    fn backup_authorizations(mode in any::<u8>(), bytes in prop::collection::vec(any::<u8>(), 0..=64)) {
        check_authorizations(mode, &bytes);
    }

    #[test]
    fn incremental_matches_replay(cuts in prop::collection::btree_set(0usize..=END, 0..=10),
        chunk in 1usize..=4096) {
        let mut a = new_client();
        let mut b = new_client();
        for client in [&mut a, &mut b] {
            client.register_own(HISTORY.owner, None);
            client.authorize_publish(&HISTORY.entries[0], |_, _| true).unwrap();
            // Local confirmation depends on the checkpoint actually observed.
            sync(client, 1, 1, 1024);
        }
        for size in cuts.into_iter().filter(|&size| size >= 1) { sync(&mut a, size, size as u64, chunk); }
        sync(&mut a, END, 100, chunk);
        sync(&mut b, END, 100, 8192);
        prop_assert_eq!(a.snapshot(), b.snapshot());
    }

    #[test]
    fn freshness_model(size in 0u8..10, clocks in prop::array::uniform3(0u8..60),
        delta in 0u8..20, fault in 0u8..8, chunk in 1usize..=1024) {
        check_freshening(size, clocks, delta, fault, chunk);
    }

    #[test]
    fn local_state_model(ops in prop::collection::vec(any::<u8>(), 1..=16), chunk in 1usize..=1024) {
        check_state(&ops, chunk);
    }

    #[test]
    fn damaged_sync_is_atomic(mode in 0u8..5, position in any::<usize>(), bit in 0u8..8, chunk in 1usize..=1024) {
        check_damage(mode, position, bit, chunk);
    }
}

#[test]
fn owner_updates_include_only_new_changes() {
    let h = &*HISTORY;
    let mut client = new_client();
    client.register_own(h.owner, None);
    client
        .authorize_publish(&h.entries[0], |_, _| true)
        .unwrap();
    let pending = client.snapshot().own[&h.owner].pending.clone();
    for (size, indices) in [(5, &[3][..]), (7, &[5, 6][..]), (7, &[][..])] {
        let ingest = stream(
            client.begin(&h.checkpoints[size], || Some(10)).unwrap(),
            &h.log,
            1024,
        )
        .unwrap();
        let report = ingest
            .commit(
                || Some(10),
                |update| {
                    if indices.is_empty() {
                        assert!(update.own.is_empty());
                    } else {
                        let change = &update.own[&h.owner];
                        assert_eq!(
                            change.promotion.as_ref(),
                            if size == 5 { pending.as_ref() } else { None }
                        );
                        assert!(change.alerts.keys().copied().eq(indices.iter().copied()));
                    }
                    true
                },
            )
            .unwrap();
        assert!(report.own_alerts.contains(&h.owner));
        assert_eq!(report.confirmed.contains(&h.owner), size == 5);
    }
    let own = &client.snapshot().own[&h.owner];
    assert!(own.pending.is_none());
    assert_eq!(own.active, pending.unwrap().ek);
    assert!(own.unreviewed.keys().copied().eq([3, 5, 6]));
    assert_eq!(own.authorized.len(), 1);
}

#[test]
fn exact_confirmation_and_persistent_alerts() {
    let h = &*HISTORY;
    let mut client = new_client();
    client.register_own(h.owner, None);
    assert!(client.own_state_matches(h.owner));
    assert_eq!(
        client.authorize_publish(&h.entries[0], |_, _| false),
        Err(Error::CommitFailed)
    );
    assert!(client.snapshot().own[&h.owner].authorized.is_empty());
    client
        .authorize_publish(&h.entries[0], |_, _| true)
        .unwrap();
    // A later publication reuses the same key but has a different leaf hash.
    assert!(sync(&mut client, 7, 10, 1024).confirmed.is_empty());
    let own = &client.snapshot().own[&h.owner];
    assert!(own.pending.is_some());
    assert!(own.active.is_none());
    assert_eq!(own.unreviewed.len(), 3);
    assert!(sync(&mut client, 7, 11, 1024).own_alerts.contains(&h.owner));
    for i in [3, 5, 6] {
        client.review(h.owner, i).unwrap();
    }
    assert!(!client.own_state_matches(h.owner));
    check_state(&[10, 1, 2, 3, 7, 15, 14, 14, 14, 8], 37);
    check_state(&[10, 1, 11, 6, 12, 7, 14, 15, 9], 1024);
}

#[test]
fn offline_decisions() {
    let h = &*HISTORY;
    let mut client = new_client();
    client.register_own(h.owner, None);
    assert_eq!(client.contact(h.peer), Contact::Unchecked);
    assert_eq!(
        client.recipients(h.owner, [h.peer], |_| true),
        Err(Error::Unchecked)
    );
    client
        .authorize_publish(&h.entries[0], |_, _| true)
        .unwrap();
    sync(&mut client, 2, 10, 37);
    assert_eq!(client.resolve_sender(witness(0)), Sender::Valid);
    assert_eq!(client.contact(witness(0)), Contact::NoEncryptionKey);
    assert_eq!(
        client.recipients(h.owner, [h.owner], |_| false),
        Err(Error::NoEncryptionKey)
    );
    assert_eq!(
        client
            .recipients(h.owner, [h.peer, h.peer, h.owner], |_| true)
            .unwrap()
            .len(),
        2
    );
    assert!(client.snapshot().is_stale(20, 18));
    assert!(!client.snapshot().is_stale(20, 19));
    assert_eq!(
        client.import_revoke(&h.entries[1]),
        Err(Error::Event(actual_trash_keys::Error::Malformed))
    );
    let mut forged = h.entries[7].clone();
    *forged.last_mut().unwrap() ^= 1;
    assert!(client.import_revoke(&forged).is_err());
    assert_eq!(client.import_revoke(&h.entries[7]).unwrap(), h.peer);
    sync(&mut client, 3, 21, 117);
    assert_eq!(client.contact(h.peer), Contact::Revoked);
    assert_eq!(
        client.recipients(h.owner, [h.peer], |_| true),
        Err(Error::Revoked)
    );
    assert_matches!(
        client.snapshot().identities[&h.peer],
        actual_trash_keys::State::Active { .. }
    );
    assert!(client.own_state_matches(h.owner));
    client.import_revoke(&h.entries[8]).unwrap();
    assert!(!client.own_state_matches(h.owner));
    assert_eq!(client.resolve_sender(h.owner), Sender::Revoked);
}

#[test]
fn cold_boot_and_opt_out() {
    let h = &*HISTORY;
    let mut client = new_client();
    for n in [0, 2] {
        sync(&mut client, n, 302, 97);
        assert_eq!(
            client.snapshot().freshness,
            Some(Freshness::NotFresh(Reason::StaleCheckpoint))
        );
        assert_eq!(client.resolve_sender(h.peer), Sender::Unchecked);
        assert_eq!(client.contact(h.peer), Contact::Unchecked);
        assert_eq!(client.snapshot().last_verified_sync_time, None);
    }
    sync(&mut client, 2, 6, 97);
    assert_eq!(client.resolve_sender(h.peer), Sender::Valid);

    let mut client = Client::new(&DATA.log, WitnessPolicy::new([], 0, 0).unwrap());
    let ingest = client.begin(&h.checkpoints[2], || panic!()).unwrap();
    stream(ingest, &h.log, 1024)
        .unwrap()
        .commit(|| panic!(), |_| true)
        .unwrap();
    assert_eq!(
        client.snapshot().freshness,
        Some(Freshness::NotFresh(Reason::NoWitnesses))
    );
    assert_eq!(client.snapshot().last_verified_sync_time, None);
    assert_matches!(client.contact(h.peer), Contact::Ready(_));
}

#[test]
fn detect_forks_and_replay() {
    let h = &*HISTORY;
    let mut client = new_client();
    sync(&mut client, 5, 1, 1024);
    assert_eq!(
        client.begin(&h.fork, || Some(2)).err(),
        Some(Error::Checkpoint(checkpoint::Error::Equivocation))
    );
    sync(&mut client, 5, 301, 1024);
    assert_eq!(client.snapshot().freshness, Some(Freshness::Verified));
    assert_eq!(client.snapshot().last_verified_sync_time, Some(1));
    assert!(client.snapshot().is_stale(0, u64::MAX));
    assert!(client.snapshot().is_stale(None, u64::MAX));
    sync(&mut client, 5, 302, 1024);
    assert_eq!(
        client.snapshot().freshness,
        Some(Freshness::NotFresh(Reason::StaleCheckpoint))
    );
    assert_eq!(client.snapshot().last_verified_sync_time, Some(1));
    sync(&mut client, 5, 0, 1024);
    assert_eq!(
        client.snapshot().freshness,
        Some(Freshness::NotFresh(Reason::ClockError))
    );
}

#[test]
fn expiration_during_ingestion_still_delivers_revocations() {
    let h = &*HISTORY;
    for (start, end, reason) in [
        (Some(301), Some(302), Reason::StaleCheckpoint),
        (Some(9), Some(8), Reason::ClockError),
        (None, Some(2), Reason::ClockError),
        (Some(2), None, Reason::ClockError),
    ] {
        let mut client = new_client();
        let ingest = client.begin(&h.checkpoints[8], || start).unwrap();
        if start.is_some() {
            assert_eq!(ingest.initial_freshness(), Freshness::Verified);
        }
        stream(ingest, &h.log, 257)
            .unwrap()
            .commit(|| end, |_| true)
            .unwrap();
        assert_eq!(
            client.snapshot().freshness,
            Some(Freshness::NotFresh(reason))
        );
        assert_eq!(client.snapshot().last_verified_sync_time, None);
        assert_eq!(client.contact(h.peer), Contact::Revoked);
        assert_eq!(client.contact(h.owner), Contact::Unchecked);
    }
}

#[test]
fn interrupted_and_deferred_updates_preserve_committed_data() {
    let h = &*HISTORY;
    let mut client = new_client();
    client.register_own(h.owner, None);
    sync(&mut client, 2, 11, 64);
    let before = client.snapshot().clone();
    for mode in 0..4 {
        let mut ingest = client.begin(&h.checkpoints[7], || Some(12)).unwrap();
        let tile = h.log.event_tile(ingest.next_tile().unwrap());
        ingest.feed(&tile[..tile.len() - 1]).unwrap();
        match mode {
            0 => drop(ingest),
            1 => assert_eq!(
                ingest.commit(|| Some(12), |_| panic!()),
                Err(Error::Incomplete)
            ),
            2 => assert_eq!(ingest.defer(|_| false), Err(Error::CommitFailed)),
            _ => assert!(matches!(
                ingest.finish_tile(),
                Err(Error::Log(tlog::Error::InvalidTile))
            )),
        }
        assert_eq!(client.snapshot(), &before);
    }
    let mut ingest = client.begin(&h.checkpoints[7], || Some(12)).unwrap();
    let tile = h.log.event_tile(ingest.next_tile().unwrap());
    ingest.feed(&tile[..tile.len() - 1]).unwrap();
    let mut expected = before;
    let report = ingest
        .defer(|status| {
            expected.freshness = Some(status);
            true
        })
        .unwrap();
    assert!(report.invalid_entries.is_empty());
    assert!(report.own_alerts.is_empty());
    assert!(report.confirmed.is_empty());
    assert_eq!(client.snapshot(), &expected);
    assert_eq!(
        expected.freshness,
        Some(Freshness::NotFresh(Reason::BudgetDeferred))
    );
    assert_eq!(expected.last_verified_sync_time, Some(1));
    assert!(matches!(
        client.begin(&h.checkpoints[0], || Some(12)),
        Err(Error::Checkpoint(checkpoint::Error::Rollback))
    ));
    expected.frontier = tlog::Frontier::default();
    assert!(matches!(
        Client::restore(
            &DATA.log,
            WitnessPolicy::new(&DATA.keys, 2, 0).unwrap(),
            expected
        ),
        Err(Error::RootMismatch)
    ));
}

#[test]
fn tile_failure_modes() {
    let h = &*HISTORY;
    let mut client = new_client();
    let mut ingest = client.begin(&h.checkpoints[5], || Some(5)).unwrap();
    let mut bytes = h.log.event_tile(ingest.next_tile().unwrap());
    bytes.push(0);
    assert_eq!(
        ingest.feed(&bytes),
        Err(Error::Log(tlog::Error::InvalidTile))
    );
    drop(ingest);
    assert_eq!(client.snapshot(), &Default::default());
}

#[test]
fn live_witness_and_multi_tile_resume() {
    use super::{
        log::Log,
        support::{checkpoints::VECTORS, vector::mldsa_sign_with_rnd},
    };
    use actual_trash_keys::{
        checkpoint::{CheckpointBody, CheckpointBuilder},
        witness::{CosignRequest, Decision, Signing, WitnessState},
    };
    use verified_garbage::mldsa87::SigningKey87;

    let log_key = SigningKey87::from_seed(&VECTORS.bytes("log_seed")).unwrap();
    let signer = SigningKey87::from_seed(&VECTORS.bytes("w0_seed")).unwrap();
    let mut witness_state = WitnessState::genesis(&DATA.log, &DATA.keys[0]);
    let mut log = Log::default();
    let mut client = Client::new(
        &DATA.log,
        WitnessPolicy::new(&DATA.keys[..1], 1, 0).unwrap(),
    );
    for size in [255u64, 513] {
        log.grow_to(size - 1);
        log.append(&HISTORY.entries[if size == 255 { 1 } else { 7 }]);
        let body = CheckpointBody::from_frontier(&DATA.log, &log.frontier);
        let request = body.signing_request(&DATA.log).unwrap();
        let sig = mldsa_sign_with_rnd(
            &log_key,
            request.context(),
            request.message(),
            &[size as u8; 32],
        );
        let signed = request.finish(&sig).unwrap();
        let old = witness_state.last_body().tree_size();
        let proof = log.proof(old, size);
        let wire = CosignRequest::new(old, &proof, signed).unwrap().encode();
        let req = CosignRequest::parse(&wire)
            .unwrap()
            .verify(&DATA.log)
            .unwrap();
        let Decision::Advance(advance) = witness_state.plan(req).unwrap() else {
            panic!()
        };
        let Signing::Request(sign) = advance.commit(|_, _| true).unwrap().at(Some(size)).unwrap()
        else {
            panic!()
        };
        let sig = mldsa_sign_with_rnd(&signer, sign.context(), sign.message(), &[size as u8; 32]);
        let mut builder = CheckpointBuilder::new(signed);
        builder
            .add(
                &DATA.keys[0],
                sign.finish(&sig, |_, _| true).unwrap().as_bytes(),
            )
            .unwrap();
        let ingest = client.begin(builder.as_bytes(), || Some(size)).unwrap();
        let report = stream(ingest, &log, 3)
            .unwrap()
            .commit(
                || Some(size),
                |update| {
                    assert_eq!(update.identities.len(), 1);
                    assert_eq!(update.checkpoint, builder.as_bytes());
                    true
                },
            )
            .unwrap();
        assert_eq!(report.invalid_entries.len() as u64, size - old - 1);
        assert_eq!(client.snapshot().frontier, log.frontier);
        assert_eq!(client.snapshot().freshness, Some(Freshness::Verified));
        assert_eq!(
            client.resolve_sender(HISTORY.peer),
            if size == 255 {
                Sender::Valid
            } else {
                Sender::Revoked
            }
        );
    }
}
