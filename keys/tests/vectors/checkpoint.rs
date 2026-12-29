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
    witness::{CosignRequest, Decision, WitnessCheckpoint, WitnessState},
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
            Decision::Sign(sign) if n == 0 => sign,
            Decision::Advance(proposal) if n > 0 => proposal
                .commit(|old, next| {
                    assert_eq!(*old, durable);
                    durable = *next;
                    true
                })
                .unwrap(),
            _ => panic!("incorrect signing decision"),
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
        assert_eq!(reply.as_slice(), data.signatures[n as usize]);
        if n == 3 {
            builder
                .add(&data.keys[2], &VECTORS.bytes_vec("w2_3"))
                .unwrap();
            builder.add(&data.keys[0], reply).unwrap();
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
            assert_eq!(response.as_ref().unwrap(), &data.response);
        }
        let bytes = state.last_signed().unwrap();
        assert_eq!(bytes.as_slice(), response.as_ref().unwrap());
        let direct = WitnessCheckpoint::verify(bytes, &data.log, &data.keys[0]).unwrap();
        assert_eq!(direct.signed().body(), body);
        assert_eq!(direct.signed().signature(), sig.as_ref());
        assert_eq!(direct.signature(), sig0.as_ref());
    }
}

#[test]
fn duplicate_body_with_another_valid_log_signature_reuses_the_cache() {
    let data = &*DATA;
    let mut state = WitnessState::restore(
        &data.log,
        &data.keys[0],
        data.bodies[3],
        Some(&data.response),
    )
    .unwrap();
    let log = SigningKey87::from_seed(&VECTORS.bytes("log_seed")).unwrap();
    let request = data.bodies[3].signing_request(&data.log).unwrap();
    let alternate = mldsa_sign_with_rnd(&log, request.context(), request.message(), &[42; 32]);
    assert_ne!(alternate.as_slice(), &data.response[136..4763]);
    let signed = request.finish(&alternate).unwrap();
    let duplicate = CosignRequest::new(3, &[], signed)
        .unwrap()
        .verify(&data.log)
        .unwrap();
    let Decision::Cached(sig) = state.plan(duplicate).unwrap() else {
        panic!("duplicate must not invoke the signer");
    };
    assert_eq!(sig.as_slice(), data.signatures[3]);
    assert_eq!(state.last_signed().unwrap().as_slice(), data.response);
}

#[test]
fn verify_witnesses_before_inclusion() {
    let data = &*DATA;
    let direct = WitnessCheckpoint::verify(&data.response, &data.log, &data.keys[0]).unwrap();
    let mut builder = CheckpointBuilder::new(direct.signed());
    for key in [&data.keys[1], &data.log] {
        assert_eq!(
            builder.add(key, direct.signature()),
            Err(Error::InvalidWitnessSignature)
        );
    }
    assert_eq!(
        builder.add(&data.log, direct.signed().signature()),
        Err(Error::InvalidWitnessSignature)
    );
    assert_eq!(
        builder.add(&data.keys[0], &direct.signature()[..4626]),
        Err(Error::Malformed)
    );
    assert_eq!(builder.as_bytes().len(), 4765);
    builder.add(&data.keys[0], direct.signature()).unwrap();
    assert_eq!(
        builder.add(&data.keys[0], direct.signature()),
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
        Some(&data.response),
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
    assert!(WitnessState::restore(&data.log, &data.keys[0], fork, Some(&data.response)).is_err());
    assert!(
        WitnessState::restore(
            &data.log,
            &data.keys[0],
            data.bodies[2],
            Some(&data.response)
        )
        .is_err()
    );
    assert_eq!(state.last_signed().unwrap().as_slice(), data.response);
}
