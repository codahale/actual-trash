use super::{
    proptest_config,
    support::{checkpoints::DATA, client::*},
};
use actual_trash_keys::{
    checkpoint::{self, WitnessPolicy},
    client::{Client, Contact, Error, Freshness, Reason, Reply, Sender},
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
    fn freshness_model(size in 0u8..10, witnesses in prop::array::uniform3(0u8..60),
        retry in 0u8..20, fault in 0u8..8, chunk in 1usize..=1024) {
        check_freshening(size, witnesses, retry, fault, chunk);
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
        let checks = client
            .begin(&h.checkpoints[size])
            .unwrap()
            .checks(None)
            .unwrap();
        let ingest = stream(checks.verify(|_| None).unwrap(), &h.log, 1024).unwrap();
        let report = ingest
            .commit(10, |update| {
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
            })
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
    assert!(client.snapshot().is_stale(20, 9));
    assert!(!client.snapshot().is_stale(20, 10));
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
        let cp = &h.checkpoints[n];
        let bytes = response(cp, 0);
        let round = client
            .begin(cp)
            .unwrap()
            .observe(witness(0), Reply::Direct(&bytes))
            .unwrap()
            .observe(witness(0), Reply::Direct(&bytes))
            .unwrap()
            .observe(witness(1), Reply::Cached)
            .unwrap()
            .observe(witness(2), Reply::Direct(&bytes))
            .unwrap();
        let report = stream(
            round.checks(None).unwrap().verify(|_| None).unwrap(),
            &h.log,
            97,
        )
        .unwrap()
        .commit(5, |_| true)
        .unwrap();
        assert_eq!(report.warnings.len(), 2);
        assert_eq!(
            client.snapshot().freshness,
            Some(Freshness::NotFresh(Reason::WitnessShortfall))
        );
        assert_eq!(client.resolve_sender(h.peer), Sender::Unchecked);
        assert_eq!(client.contact(h.peer), Contact::Unchecked);
        assert_eq!(client.snapshot().last_verified_sync_time, None);
    }
    sync(&mut client, 2, 6, 97);
    assert_eq!(client.resolve_sender(h.peer), Sender::Valid);

    let mut client = Client::new(&DATA.log, WitnessPolicy::new([], 0, 0).unwrap());
    let round = client.begin(&h.checkpoints[2]).unwrap();
    assert_eq!(round.witnesses().count(), 0);
    let ingest = round.checks(None).unwrap().verify(|_| None).unwrap();
    stream(ingest, &h.log, 1024)
        .unwrap()
        .commit(42, |_| true)
        .unwrap();
    assert_eq!(
        client.snapshot().freshness,
        Some(Freshness::NotFresh(Reason::NoWitnesses))
    );
    assert_eq!(client.snapshot().last_verified_sync_time, None);
    assert_matches!(client.contact(h.peer), Contact::Ready(_));
}

#[test]
fn detect_forks_including_above_target() {
    let h = &*HISTORY;
    let mut client = new_client();
    let conflicting = response(&h.fork, 0);
    assert!(matches!(
        client
            .begin(&h.checkpoints[5])
            .unwrap()
            .observe(witness(0), Reply::Direct(&conflicting)),
        Err(Error::Checkpoint(checkpoint::Error::Equivocation))
    ));
    for n in [2, 7] {
        let checks = client
            .begin(&h.checkpoints[n])
            .unwrap()
            .observe(witness(0), Reply::Direct(&conflicting))
            .unwrap()
            .checks(None)
            .unwrap();
        assert!(!checks.hash_tiles().is_empty());
        assert!(matches!(
            checks.verify(|tile| h.log.hash_tile(tile)),
            Err(Error::Log(tlog::Error::InvalidProof))
        ));
    }
    // The original log response remains in the pairwise checks after promotion.
    let mut round = client.begin(&h.fork).unwrap();
    for i in 0..2 {
        round = round
            .observe(witness(i), Reply::Direct(&response(&h.checkpoints[7], i)))
            .unwrap();
    }
    assert!(matches!(
        round
            .checks(None)
            .unwrap()
            .verify(|tile| h.log.hash_tile(tile)),
        Err(Error::Log(tlog::Error::InvalidProof))
    ));
    assert_eq!(client.snapshot(), &Default::default());
}

#[test]
fn lag_and_unavailable_tiles() {
    let h = &*HISTORY;
    let mut client = new_client();
    client.register_own(h.owner, None);
    client
        .authorize_publish(&h.entries[0], |_, _| true)
        .unwrap();
    sync(&mut client, 1, 10, 100);
    let round = client
        .begin(&h.checkpoints[2])
        .unwrap()
        .observe(witness(0), Reply::Direct(&response(&h.checkpoints[7], 0)))
        .unwrap();
    let ingest = round.checks(None).unwrap().verify(|_| None).unwrap();
    stream(ingest, &h.log, 103)
        .unwrap()
        .commit(20, |_| true)
        .unwrap();
    assert_eq!(client.snapshot().last_verified_sync_time, Some(10));
    assert_eq!(
        client.recipients(h.owner, [h.peer], |_| true),
        Err(Error::WitnessLag)
    );
    let mut round = client.begin(&h.checkpoints[8]).unwrap();
    for i in 0..2 {
        round = round
            .observe(witness(i), Reply::Direct(&response(&h.checkpoints[9], i)))
            .unwrap();
    }
    let ingest = round.checks(None).unwrap().verify(|_| None).unwrap();
    stream(ingest, &h.log, 233)
        .unwrap()
        .commit(30, |_| true)
        .unwrap();
    assert_eq!(client.snapshot().frontier.size(), 8);
    assert_eq!(client.resolve_sender(h.peer), Sender::Revoked);
    assert_eq!(
        client.snapshot().freshness,
        Some(Freshness::NotFresh(Reason::WitnessLag))
    );
    assert_eq!(client.snapshot().last_verified_sync_time, Some(10));
    check_freshening(1, [7, 7, 7], 1, 0, 77);
    check_freshening(1, [7, 7, 7], 2, 1, 77);
    check_freshening(1, [7, 7, 7], 7, 0, 77);
    check_freshening(2, [2, 2, 51], 10, 0, 77);
}

#[test]
fn interrupted_and_deferred_updates_preserve_committed_data() {
    let h = &*HISTORY;
    let mut client = new_client();
    client.register_own(h.owner, None);
    sync(&mut client, 2, 11, 64);
    let before = client.snapshot().clone();
    for mode in 0..4 {
        let mut ingest = client
            .begin(&h.checkpoints[7])
            .unwrap()
            .checks(None)
            .unwrap()
            .verify(|_| None)
            .unwrap();
        let tile = h.log.event_tile(ingest.next_tile().unwrap());
        ingest.feed(&tile[..tile.len() - 1]).unwrap();
        match mode {
            0 => drop(ingest),
            1 => assert_eq!(ingest.commit(12, |_| panic!()), Err(Error::Incomplete)),
            2 => assert_eq!(ingest.defer(|_| false), Err(Error::CommitFailed)),
            _ => assert!(matches!(
                ingest.finish_tile(),
                Err(Error::Log(tlog::Error::InvalidTile))
            )),
        }
        assert_eq!(client.snapshot(), &before);
    }
    let mut ingest = client
        .begin(&h.checkpoints[7])
        .unwrap()
        .checks(None)
        .unwrap()
        .verify(|_| None)
        .unwrap();
    let tile = h.log.event_tile(ingest.next_tile().unwrap());
    ingest.feed(&tile[..tile.len() - 1]).unwrap();
    let mut expected = before;
    let report = ingest
        .defer(|status| {
            expected.freshness = Some(status);
            true
        })
        .unwrap();
    assert_eq!(report.warnings.len(), 3);
    assert!(report.invalid_entries.is_empty());
    assert!(report.own_alerts.is_empty());
    assert!(report.confirmed.is_empty());
    assert_eq!(client.snapshot(), &expected);
    assert_eq!(
        expected.freshness,
        Some(Freshness::NotFresh(Reason::BudgetDeferred))
    );
    assert_eq!(expected.last_verified_sync_time, Some(11));
    assert!(matches!(
        client.begin(&h.checkpoints[0]),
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
    let behind = response(&h.checkpoints[1], 0);
    let ahead = response(&h.checkpoints[5], 0);
    let checks = client
        .begin(&h.checkpoints[2])
        .unwrap()
        .observe(witness(0), Reply::Direct(&behind))
        .unwrap()
        .checks(None)
        .unwrap();
    assert!(matches!(checks.verify(|_| None), Err(Error::Unavailable)));
    let checks = client
        .begin(&h.checkpoints[2])
        .unwrap()
        .observe(witness(0), Reply::Direct(&ahead))
        .unwrap()
        .checks(None)
        .unwrap();
    assert!(matches!(
        checks.verify(|_| Some(&[0; 63])),
        Err(Error::Log(tlog::Error::InvalidTile))
    ));
    let mut round = client.begin(&h.checkpoints[1]).unwrap();
    for i in 0..2 {
        round = round
            .observe(witness(i), Reply::Direct(&response(&h.checkpoints[5], i)))
            .unwrap();
    }
    let checks = round.checks(None).unwrap();
    let mut ingest = checks.verify(|tile| h.log.hash_tile(tile)).unwrap();
    let mut bytes = h.log.event_tile(ingest.next_tile().unwrap());
    bytes.push(0);
    assert_eq!(
        ingest.feed(&bytes),
        Err(Error::Log(tlog::Error::InvalidTile))
    );
    assert!(ingest.unavailable().is_err());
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
        witness::{CosignRequest, Decision, WitnessState},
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
    let mut first = Vec::new();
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
        let sign = advance.commit(|_, _| true).unwrap();
        let sig = mldsa_sign_with_rnd(&signer, sign.context(), sign.message(), &[size as u8; 32]);
        let mut builder = CheckpointBuilder::new(signed);
        builder
            .add(&DATA.keys[0], sign.finish(&sig, |_, _| true).unwrap())
            .unwrap();
        if first.is_empty() {
            first.extend_from_slice(builder.as_bytes());
        }
        let round = client
            .begin(&first)
            .unwrap()
            .observe(
                witness(0),
                Reply::Direct(witness_state.last_signed().unwrap()),
            )
            .unwrap();
        assert_eq!(round.needs_retry(), size == 513);
        let checks = round.checks(None).unwrap();
        let ingest = checks.verify(|tile| log.hash_tile(tile)).unwrap();
        let report = stream(ingest, &log, 3)
            .unwrap()
            .commit(size, |update| {
                assert_eq!(update.identities.len(), 1);
                assert_eq!(update.checkpoint, builder.as_bytes());
                true
            })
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
