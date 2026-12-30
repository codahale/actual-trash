use super::{
    checkpoints::{DATA, VECTORS},
    log::Log,
    mldsa_sign_with_rnd,
};
use actual_trash_keys::{
    Identity,
    checkpoint::{
        CheckpointBody, CheckpointBuilder, Error, Signature, WitnessPolicy, WitnessedCheckpoint,
    },
    witness::{CosignRequest, Decision, Signing, WitnessState},
};
use verified_garbage::mldsa87::SigningKey87;

#[test]
fn end_to_end_checkpoint_round() {
    let data = &*DATA;
    let mut log = Log::default();
    let operator = SigningKey87::from_seed(&VECTORS.bytes("log_seed")).unwrap();
    assert_eq!(operator.verifying_key(), &data.log);
    let mut state = WitnessState::genesis(&data.log, &data.keys[0]);
    let mut durable = state.last_body();
    let mut response = None;
    assert!(state.last_signed().is_none());
    for n in 0..=3 {
        log.grow_to(n);
        let body = CheckpointBody::from_frontier(&data.log, &log.frontier);
        assert_eq!(body, data.bodies[n as usize]);
        let request = body.signing_request(&data.log).unwrap();
        assert_eq!(request.context(), b"actual-trash-v1 sig:log:checkpoint");
        let sig = mldsa_sign_with_rnd(
            &operator,
            request.context(),
            request.message(),
            &VECTORS.bytes(&format!("log_{n}_rnd")),
        );
        assert_eq!(sig.as_slice(), VECTORS.bytes_vec(&format!("log_{n}")));
        let signed = request.finish(&sig).unwrap();
        let mut builder = CheckpointBuilder::new(signed);
        let proof = log.proof(durable.tree_size(), n);
        let wire = CosignRequest::new(durable.tree_size(), &proof, signed)
            .unwrap()
            .encode();
        if n == 3 {
            assert_eq!(wire, VECTORS.bytes_vec("cosign_2_3"));
            assert_eq!(
                CosignRequest::new(0, &[], signed).unwrap().encode(),
                VECTORS.bytes_vec("cosign_0_3")
            );
        }
        let parsed = CosignRequest::parse(&wire).unwrap();
        assert_eq!(parsed.log_id(), Identity::from(&data.log));
        assert_eq!(parsed.encode(), wire);
        let decision = state.plan(parsed.verify(&data.log).unwrap()).unwrap();
        let sign = match decision {
            Decision::Current(sign) if n == 0 => sign,
            Decision::Advance(proposal) if n > 0 => proposal
                .commit(|old, next| {
                    assert_eq!(*old, durable);
                    durable = *next;
                    true
                })
                .unwrap(),
            _ => panic!("incorrect signing decision"),
        };
        let Signing::Request(sign) = sign.at(Some(100)).unwrap() else {
            panic!()
        };
        assert_eq!(durable, body);
        assert_eq!(sign.context(), b"actual-trash-v1 sig:log:witness");
        let witness = SigningKey87::from_seed(&VECTORS.bytes("w0_seed")).unwrap();
        let sig0 = mldsa_sign_with_rnd(
            &witness,
            sign.context(),
            sign.message(),
            &VECTORS.bytes(&format!("w0_{n}_rnd")),
        );
        let reply = sign
            .finish(&sig0, |expected, bytes| {
                assert_eq!(*expected, durable);
                response = Some(bytes.to_vec());
                true
            })
            .unwrap();
        assert_eq!(reply.as_bytes().as_slice(), data.replies[n as usize]);
        if n == 3 {
            builder
                .add(&data.keys[2], &VECTORS.bytes_vec("w2_3"))
                .unwrap();
            builder.add(&data.keys[0], reply.as_bytes()).unwrap();
            builder
                .add(&data.keys[1], &VECTORS.bytes_vec("w1_3"))
                .unwrap();
            assert_eq!(builder.as_bytes(), data.checkpoint);
            let policy = WitnessPolicy::new(&data.keys, 2, 0).unwrap();
            let cp = WitnessedCheckpoint::parse(&data.checkpoint)
                .unwrap()
                .verify(&data.log, &policy, Some(&data.bodies[2]))
                .unwrap();
            assert_eq!(cp.body(), body);
            assert_eq!(cp.as_bytes(), data.checkpoint);
            assert_eq!(response.as_ref().unwrap(), &data.last_signed);
        }
        let bytes = state.last_signed().unwrap();
        assert_eq!(bytes.as_slice(), response.as_ref().unwrap());
        assert_eq!(&bytes[136..4763], sig.as_slice());
        assert_eq!(&bytes[4771..], sig0.as_slice());
    }
}

#[test]
fn duplicate_body_with_another_valid_log_signature_reuses_the_cache() {
    let data = &*DATA;
    let mut state = WitnessState::restore(
        &data.log,
        &data.keys[0],
        data.bodies[3],
        Some(&data.last_signed),
    )
    .unwrap();
    let log = SigningKey87::from_seed(&VECTORS.bytes("log_seed")).unwrap();
    let request = data.bodies[3].signing_request(&data.log).unwrap();
    let alternate = mldsa_sign_with_rnd(&log, request.context(), request.message(), &[42; 32]);
    assert_ne!(alternate.as_slice(), &data.last_signed[136..4763]);
    let signed = request.finish(&alternate).unwrap();
    let duplicate = CosignRequest::new(3, &[], signed)
        .unwrap()
        .verify(&data.log)
        .unwrap();
    let Decision::Current(current) = state.plan(duplicate).unwrap() else {
        panic!()
    };
    let Signing::Cached(sig) = current.at(Some(159)).unwrap() else {
        panic!("duplicate must not invoke the signer");
    };
    assert_eq!(sig.as_bytes().as_slice(), data.replies[3]);
    assert_eq!(state.last_signed().unwrap().as_slice(), data.last_signed);
}

#[test]
fn verify_witnesses_before_inclusion() {
    let data = &*DATA;
    let signed = data.bodies[3]
        .signing_request(&data.log)
        .unwrap()
        .finish(data.checkpoint[136..4763].try_into().unwrap())
        .unwrap();
    let reply = data.replies[3].as_slice();
    let mut builder = CheckpointBuilder::new(signed);
    for key in [&data.keys[1], &data.log] {
        assert_eq!(builder.add(key, reply), Err(Error::InvalidWitnessSignature));
    }
    assert_eq!(
        builder.add(&data.log, signed.signature()),
        Err(Error::Malformed)
    );
    assert_eq!(
        builder.add(&data.keys[0], &reply[..4634]),
        Err(Error::Malformed)
    );
    assert_eq!(builder.as_bytes().len(), 4765);
    builder.add(&data.keys[0], reply).unwrap();
    assert_eq!(
        builder.add(&data.keys[0], reply),
        Err(Error::DuplicateWitness)
    );
    assert_eq!(data.verify(builder.as_bytes(), 1, 1), Ok(data.bodies[3]));
}

#[test]
fn rollback_and_equivocation() {
    let data = &*DATA;
    let fork = CheckpointBody::parse(&VECTORS.bytes_vec("body_fork")).unwrap();
    let sig: Signature = VECTORS.bytes("log_fork");
    let signed = fork
        .signing_request(&data.log)
        .unwrap()
        .finish(&sig)
        .unwrap();
    let mut state = WitnessState::restore(
        &data.log,
        &data.keys[0],
        data.bodies[3],
        Some(&data.last_signed),
    )
    .unwrap();
    let policy = WitnessPolicy::new([], 0, 0).unwrap();
    let conflicting = CheckpointBuilder::new(signed);
    let parsed = WitnessedCheckpoint::parse(conflicting.as_bytes()).unwrap();
    assert_eq!(
        parsed
            .verify(&data.log, &policy, Some(&data.bodies[3]))
            .unwrap_err(),
        Error::Equivocation
    );
    let request = CosignRequest::new(0, &[], signed)
        .unwrap()
        .verify(&data.log)
        .unwrap();
    assert_eq!(state.plan(request).err(), Some(Error::Equivocation));
    let sig: Signature = VECTORS.bytes("log_2");
    let older = data.bodies[2]
        .signing_request(&data.log)
        .unwrap()
        .finish(&sig)
        .unwrap();
    let builder = CheckpointBuilder::new(older);
    let parsed = WitnessedCheckpoint::parse(builder.as_bytes()).unwrap();
    assert_eq!(
        parsed
            .verify(&data.log, &policy, Some(&data.bodies[3]))
            .unwrap_err(),
        Error::Rollback
    );
    assert!(
        WitnessState::restore(&data.log, &data.keys[0], fork, Some(&data.last_signed)).is_err()
    );
    assert!(
        WitnessState::restore(
            &data.log,
            &data.keys[0],
            data.bodies[2],
            Some(&data.last_signed)
        )
        .is_err()
    );
    assert_eq!(state.last_signed().unwrap().as_slice(), data.last_signed);
}

#[test]
fn observation_requires_a_quorum_at_the_time_of_use() {
    let policy = WitnessPolicy::new(&DATA.keys, 2, 0).unwrap();
    let cp = WitnessedCheckpoint::parse(&DATA.checkpoint)
        .unwrap()
        .verify(&DATA.log, &policy, None)
        .unwrap();
    for (now, observation) in [
        (0, None),
        (100, None),
        (101, Some(100)),
        (102, Some(101)),
        (401, Some(101)),
        (402, None),
        (u64::MAX, None),
    ] {
        assert_eq!(cp.observed_at(now), observation);
    }
    let mut tampered = DATA.checkpoint.clone();
    tampered[4765 + 64 + 7] ^= 1;
    assert_eq!(
        DATA.verify(&tampered, 3, 2),
        Err(Error::InvalidWitnessSignature)
    );
}

#[test]
fn renewal_uses_the_witness_clock_and_persists_before_release() {
    let data = &*DATA;
    let mut state = WitnessState::restore(
        &data.log,
        &data.keys[0],
        data.bodies[3],
        Some(&data.last_signed),
    )
    .unwrap();
    let retry = || {
        CosignRequest::parse(data.request(3, 3))
            .unwrap()
            .verify(&data.log)
            .unwrap()
    };
    for time in [None, Some(99)] {
        let Decision::Current(current) = state.plan(retry()).unwrap() else {
            panic!()
        };
        assert_eq!(current.at(time).err(), Some(Error::ClockError));
    }
    let witness = SigningKey87::from_seed(&VECTORS.bytes("w0_seed")).unwrap();
    for durable in [false, true] {
        let Decision::Current(current) = state.plan(retry()).unwrap() else {
            panic!()
        };
        let Signing::Request(request) = current.at(Some(160)).unwrap() else {
            panic!()
        };
        let signature = mldsa_sign_with_rnd(
            &witness,
            request.context(),
            request.message(),
            &VECTORS.bytes("renewal_rnd"),
        );
        let result = request.finish(&signature, |_, record| {
            assert_eq!(&record[4763..], VECTORS.bytes_vec("renewal"));
            durable
        });
        if !durable {
            assert_eq!(result, Err(Error::CommitFailed));
            assert_eq!(state.last_timestamp(), Some(100));
        } else {
            assert_eq!(result.unwrap().timestamp(), 160);
            assert_eq!(state.last_timestamp(), Some(160));
        }
    }
}

fn cosign(key: &SigningKey87, body: CheckpointBody, time: u64) -> Vec<u8> {
    let time = time.to_be_bytes();
    let message = [time.as_slice(), body.as_bytes()].concat();
    let sig = key
        .sign(&message, b"actual-trash-v1 sig:log:witness")
        .unwrap();
    [time.as_slice(), &sig].concat()
}

#[test]
fn a_new_witness_can_renew_a_full_checkpoint() {
    use actual_trash_keys::{
        checkpoint::MAX_WITNESSES,
        log::{Publication, Publisher},
    };
    let body = DATA.bodies[0];
    let log_sig = VECTORS.bytes("log_0");
    let signed = body
        .signing_request(&DATA.log)
        .unwrap()
        .finish(&log_sig)
        .unwrap();
    let mut builder = CheckpointBuilder::new(signed);
    let mut keys = Vec::new();
    for i in 0..=MAX_WITNESSES {
        let mut seed = [0; 32];
        seed[..2].copy_from_slice(&(i as u16).to_be_bytes());
        let key = SigningKey87::from_seed(&seed).unwrap();
        if i < MAX_WITNESSES {
            let timestamp = if i == 1 { 99 } else { 100 };
            builder
                .add(key.verifying_key(), &cosign(&key, body, timestamp))
                .unwrap();
        }
        keys.push(key);
    }
    let policy =
        WitnessPolicy::new(keys.iter().map(|k| k.verifying_key()), MAX_WITNESSES, 0).unwrap();
    let mut publisher = Publisher::restore(
        &DATA.log,
        policy.clone(),
        Publication {
            published: Some(builder.as_bytes()),
            pending: None,
        },
    )
    .unwrap();
    let spare = &keys[MAX_WITNESSES];
    let id = Identity::from(spare.verifying_key());
    assert!(!publisher.renew(id, &cosign(spare, body, 98)).unwrap());
    assert_eq!(publisher.snapshot().published.unwrap(), builder.as_bytes());
    assert!(publisher.renew(id, &cosign(spare, body, 400)).unwrap());
    assert!(!publisher.renew(id, &cosign(spare, body, 399)).unwrap());
    let verified = WitnessedCheckpoint::parse(publisher.snapshot().published.unwrap())
        .unwrap()
        .verify(&DATA.log, &policy, None)
        .unwrap();
    assert_eq!(verified.observed_at(400), Some(100));
}

#[test]
fn recheck_mixed_times_at_commit_and_never_regress_on_replay() {
    use actual_trash_keys::client::{Client, Freshness, Reason};
    let keys = [0, 1, 2, 3].map(|i| SigningKey87::from_seed(&[i; 32]).unwrap());
    let policy = WitnessPolicy::new(keys.iter().map(|k| k.verifying_key()), 3, 1).unwrap();
    let body = DATA.bodies[0];
    let log_sig = VECTORS.bytes("log_0");
    let signed = body
        .signing_request(&DATA.log)
        .unwrap()
        .finish(&log_sig)
        .unwrap();
    let checkpoint = |times: [u64; 4]| {
        let mut builder = CheckpointBuilder::new(signed);
        for (key, time) in keys.iter().zip(times) {
            builder
                .add(key.verifying_key(), &cosign(key, body, time))
                .unwrap();
        }
        builder.as_bytes().to_vec()
    };
    let mixed = checkpoint([1001, 1000, 900, 700]);
    let cp = WitnessedCheckpoint::parse(&mixed)
        .unwrap()
        .verify(&DATA.log, &policy, None)
        .unwrap();
    assert_eq!(cp.observed_at(1000), Some(700));
    assert_eq!(cp.observed_at(1001), Some(900));
    let mut client = Client::new(&DATA.log, policy);
    let mut sync = |bytes: &[u8], start, end, status, expected| {
        let ingest = client.begin(bytes, || Some(start)).unwrap();
        assert!(ingest.next_tile().is_none());
        ingest.commit(|| Some(end), |_| true).unwrap();
        assert_eq!(client.snapshot().freshness, Some(status));
        assert_eq!(client.snapshot().last_verified_sync_time, Some(expected));
    };
    sync(&mixed, 1000, 1001, Freshness::Verified, 900);
    let renewed = checkpoint([1061, 1061, 1010, 1010]);
    sync(&renewed, 1061, 1061, Freshness::Verified, 1010);
    sync(&mixed, 1061, 1061, Freshness::Verified, 1010);
    sync(
        &mixed,
        1201,
        1201,
        Freshness::NotFresh(Reason::StaleCheckpoint),
        1010,
    );
    sync(
        &checkpoint([u64::MAX; 4]),
        u64::MAX,
        u64::MAX,
        Freshness::Verified,
        u64::MAX,
    );
}
