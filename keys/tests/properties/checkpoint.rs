use super::{
    proptest_config,
    support::checkpoints::{DATA, VECTORS, check_entries, check_history},
};
use actual_trash_keys::{
    VerifyingKey87,
    checkpoint::{CheckpointBody, Error, WitnessPolicy, WitnessedCheckpoint},
    witness::{CosignRequest, Decision, Signing, WitnessState},
};
use proptest::prelude::*;

#[test]
fn replacement_and_asymmetric_policy_bounds() {
    let keys: Vec<_> = (1..=5)
        .map(|i| VerifyingKey87::from_bytes(&[i; VerifyingKey87::SIZE]))
        .collect();
    let a = WitnessPolicy::new(&keys[..4], 3, 1).unwrap();
    let b = WitnessPolicy::new(&keys[1..], 3, 1).unwrap();
    assert!(a.overlap(&a).tolerates(1));
    assert_eq!(a.overlap(&b).quorums, 1);
    assert!(!a.overlap(&b).tolerates(1));
    assert!(a.overlap(&b).tolerates(0));
    assert!(!b.overlap(&b).tolerates(usize::MAX));
    let strict = WitnessPolicy::new(&keys[..4], 4, 0).unwrap();
    assert_eq!(strict.overlap(&strict).quorums, 4);
    assert!(strict.overlap(&strict).tolerates(3));
}

#[test]
fn threshold_boundaries() {
    let keys = &DATA.keys;
    assert_eq!(WitnessPolicy::new([], 0, 0).unwrap().threshold(), 0);
    assert_eq!(WitnessPolicy::new(keys, 2, 0).unwrap().threshold(), 2);
    assert_eq!(WitnessPolicy::new(&keys[..2], 2, 1).unwrap().threshold(), 2);
    let mixed = WitnessPolicy::new(keys.iter().chain([&DATA.log]), 3, 1).unwrap();
    assert_eq!(mixed.threshold(), 3);
    // Even with three otherwise valid signatures, the log cannot be a witness.
    assert_eq!(
        WitnessedCheckpoint::parse(&DATA.checkpoint)
            .unwrap()
            .verify(&DATA.log, &mixed, None)
            .unwrap_err(),
        Error::RoleConflict
    );
    for (k, f) in [
        (0, 1),
        (1, 0),
        (2, 1),
        (2, 2),
        (4, 0),
        (usize::MAX, usize::MAX),
    ] {
        assert_eq!(
            WitnessPolicy::new(keys, k, f).err(),
            Some(Error::InvalidPolicy)
        );
    }
    assert_eq!(
        WitnessPolicy::new([&keys[0], &keys[0]], 2, 0).err(),
        Some(Error::DuplicateWitness)
    );
    check_entries(3, &[0, 1]);
    check_entries(3, &[0]);
    check_entries(3, &[0, 1, 128]); // Invalid third signature despite two valid entries.
    check_entries(1, &[0, 128]); // Invalid untrusted entry.
    check_entries(1, &[0, 2, 2]); // Duplicate untrusted ID.
}

#[test]
fn framing_boundaries() {
    let data = &*DATA;
    for len in [0, 135, 136, 4763, 4764, 4765, data.checkpoint.len() - 1] {
        assert!(WitnessedCheckpoint::parse(&data.checkpoint[..len]).is_err());
    }
    let mut bytes = data.checkpoint.clone();
    bytes.push(0);
    assert!(WitnessedCheckpoint::parse(&bytes).is_err());
    bytes.truncate(4765);
    for i in 0..=256u16 {
        if i != 0 {
            let offset = bytes.len();
            bytes.resize(offset + 4699, 0);
            bytes[offset..offset + 2].copy_from_slice(&i.to_be_bytes());
        }
        bytes[4763..4765].copy_from_slice(&i.to_be_bytes());
        assert_eq!(
            WitnessedCheckpoint::parse(&bytes).unwrap().as_bytes(),
            bytes
        );
    }
    assert_eq!(data.verify(&bytes, 0, 0), Ok(data.bodies[3]));
    bytes[4763..4765].copy_from_slice(&257u16.to_be_bytes());
    bytes.resize(bytes.len() + 4699, 0);
    assert_eq!(
        WitnessedCheckpoint::parse(&bytes).unwrap_err(),
        Error::TooManyWitnesses
    );
    let request = data.request(0, 3);
    for len in [0, 8, 9, 4771] {
        assert!(CosignRequest::parse(&request[..len]).is_err());
    }
    for count in [0, 1, 65, 66, 255] {
        let mut request = data.request(0, 3).to_vec();
        request[8] = count;
        request.splice(9..9, vec![0; usize::from(count) * 64]);
        for old in 0..=4 {
            request[7] = old;
            let valid = old <= 3 && count <= 65 && (count == 0 || old == 1 || old == 2);
            assert_eq!(CosignRequest::parse(&request).is_ok(), valid);
        }
    }
    let mut request = request.to_vec();
    request.push(0);
    assert!(CosignRequest::parse(&request).is_err());
    let mut response = data.last_signed.clone();
    for bytes in [&response[..9397], &response[..4763]] {
        assert!(
            WitnessState::restore(&data.log, &data.keys[0], data.bodies[3], Some(bytes)).is_err()
        );
    }
    response.push(0);
    assert!(
        WitnessState::restore(&data.log, &data.keys[0], data.bodies[3], Some(&response)).is_err()
    );
}

#[test]
fn malformed_genesis_and_wrong_keys() {
    let data = &*DATA;
    let mut bytes = data.checkpoint.clone();
    bytes[64..72].fill(0);
    assert_eq!(data.verify(&bytes, 0, 0), Err(Error::InvalidGenesis));
    let mut request = data.request(0, 0).to_vec();
    request[9 + 72] ^= 1;
    assert_eq!(
        CosignRequest::parse(&request).unwrap_err(),
        Error::InvalidGenesis
    );
    let mut response = data.last_signed.clone();
    response[64..72].fill(0);
    assert_eq!(
        WitnessState::restore(&data.log, &data.keys[0], data.bodies[3], Some(&response))
            .err()
            .unwrap(),
        Error::InvalidGenesis
    );
    let mut wrong_log = data.checkpoint.clone();
    wrong_log[0] ^= 1;
    assert_eq!(data.verify(&wrong_log, 0, 0), Err(Error::WrongLog));
    let parsed = CosignRequest::parse(data.request(0, 3)).unwrap();
    assert_eq!(parsed.verify(&data.keys[0]).err(), Some(Error::WrongLog));
    assert_eq!(
        WitnessState::restore(
            &data.log,
            &data.keys[1],
            data.bodies[3],
            Some(&data.last_signed)
        )
        .err()
        .unwrap(),
        Error::InvalidWitnessSignature
    );
    assert_eq!(
        WitnessState::restore(
            &data.keys[0],
            &data.keys[0],
            data.bodies[3],
            Some(&data.last_signed)
        )
        .err()
        .unwrap(),
        Error::WrongLog
    );
    assert!(CheckpointBody::parse(&[0; 137]).is_err());
}

#[test]
fn crash_recovery_and_retries() {
    check_history(&[0, 0, 1, 1, 2, 3, 3, 1]);
    check_history(&[3, 3 | 8 | 64, 3 | 8 | 128, 3, 3 | 8]);
    check_history(&[1, 2 | 16, 2 | 32 | 128, 1, 2 | 64 | 128, 2, 2, 3]);
    check_history(&[2, 3 | 4, 3 | 8, 3 | 32, 3 | 4, 3 | 128, 3]);
    let data = &*DATA;
    let mut state = WitnessState::genesis(&data.log, &data.keys[0]);
    let parsed = CosignRequest::parse(data.request(0, 3)).unwrap();
    let Decision::Advance(proposal) = state.plan(parsed.verify(&data.log).unwrap()).unwrap() else {
        panic!()
    };
    let Signing::Request(sign) = proposal.commit(|_, _| true).unwrap().at(Some(100)).unwrap()
    else {
        panic!()
    };
    assert_eq!(
        sign.finish(
            VECTORS.bytes_vec("w1_3")[8..].try_into().unwrap(),
            |_, _| panic!()
        ),
        Err(Error::InvalidWitnessSignature)
    );
    assert!(state.last_signed().is_none());
    assert_eq!(state.last_body(), data.bodies[3]);
    let stale = CosignRequest::parse(data.request(0, 3))
        .unwrap()
        .verify(&data.log)
        .unwrap();
    let Some(Error::Stale(size)) = state.plan(stale).err() else {
        panic!()
    };
    assert_eq!(size.to_be_bytes(), [0, 0, 0, 0, 0, 0, 0, 3]);
}

#[test]
fn competing_proposals_require_durable_compare_and_swap() {
    let data = &*DATA;
    let mut first = WitnessState::genesis(&data.log, &data.keys[0]);
    let mut other = WitnessState::genesis(&data.log, &data.keys[0]);
    let mut durable = first.last_body();
    let request = |target| {
        CosignRequest::parse(data.request(0, target))
            .unwrap()
            .verify(&data.log)
            .unwrap()
    };
    let Decision::Advance(a) = first.plan(request(1)).unwrap() else {
        panic!()
    };
    let Decision::Advance(b) = other.plan(request(2)).unwrap() else {
        panic!()
    };
    let mut cas = |expected: &CheckpointBody, new: &CheckpointBody| {
        if *expected != durable {
            return false;
        }
        durable = *new;
        true
    };
    let sign = a.commit(&mut cas).unwrap();
    assert_eq!(b.commit(cas).err(), Some(Error::CommitFailed));
    let Signing::Request(sign) = sign.at(Some(100)).unwrap() else {
        panic!()
    };
    assert_eq!(&sign.message()[8..], durable.as_bytes());
    assert_eq!(other.last_body(), data.bodies[0]);
}

proptest! {
    #![proptest_config(proptest_config(64, file!()))]

    #[test]
    fn policy_overlap(case in any::<[u8; 7]>()) {
        super::support::checkpoints::check_overlap(case);
    }

    #[test]
    fn threshold_model(n in 0usize..=10, k in 0usize..=11, f in 0usize..=10) {
        let keys = Vec::from_fn(n, |i| VerifyingKey87::from_bytes(&[i as u8; 2592]));
        let result = WitnessPolicy::new(&keys, k, f);
        let valid = (k == 0 && f == 0) || (k <= n && f < k && 2 * k > n + f);
        prop_assert_eq!(result.is_ok(), valid);
        if let Ok(policy) = result {
            prop_assert_eq!(policy.threshold(), k);
        }
        let pins = actual_trash_keys::certificate::Pins::new(&DATA.log, &keys, k, f);
        prop_assert_eq!(pins.is_ok(), valid && k > 0);
    }

    #[test]
    fn signer_subsets(mask in 0u8..16, now in 0u64..=800) {
        use super::support::certificates::{DATA, pins};
        let pins = pins();
        let wire = DATA.bytes_vec("all_12");
        let cert = pins.verify(&wire).unwrap();
        let mut replies = cert.replies().clone();
        for (i, id) in pins.witnesses().keys().enumerate() {
            if mask & (1 << i) == 0 {
                replies.remove(id);
            }
        }
        let result = pins.assemble(cert.body(), cert.signature(), &replies);
        if mask.count_ones() < 3 {
            prop_assert_eq!(result, Err(Error::InsufficientWitnesses));
        } else {
            let bytes = result.unwrap();
            let verified = pins.verify(&bytes).unwrap();
            prop_assert_eq!(verified.replies(), &replies);
            let mut eligible = replies.values().map(|r| r.timestamp())
                .filter(|&t| t <= now && now - t <= 300).collect::<Vec<_>>();
            eligible.sort_unstable_by(|a,b| b.cmp(a));
            prop_assert_eq!(verified.observed_at(now), eligible.get(2).copied());
        }
    }

    #[test]
    fn witness_permutations(policy in any::<u8>(), entries in prop::collection::vec(any::<u8>(), 0..=6)) {
        check_entries(policy, &entries);
    }

    #[test]
    fn witness_histories(ops in prop::collection::vec(any::<u8>(), 1..=16)) {
        check_history(&ops);
    }

    #[test]
    fn mutated_proof(old in 1usize..=2, position in any::<usize>(), bit in 0..8u8) {
        let data = &*DATA;
        let mut bytes = data.request(old, 3).to_vec();
        bytes[9 + position % ((3 - old) * 64)] ^= 1 << bit;
        let request = CosignRequest::parse(&bytes).unwrap().verify(&data.log).unwrap();
        let mut state = WitnessState::restore(&data.log, &data.keys[0], data.bodies[old], None).unwrap();
        prop_assert_eq!(state.plan(request).err(), Some(Error::InvalidProof));
        prop_assert_eq!(state.last_body(), data.bodies[old]);
        prop_assert!(state.last_signed().is_none());
    }

    #[test]
    fn changed_signatures(position in any::<usize>(), bit in 0..8u8) {
        let data = &*DATA;
        let flip = 1 << bit;
        let mut response = data.last_signed.clone();
        response[136 + position % (4627 * 2 + 8)] ^= flip;
        prop_assert!(WitnessState::restore(&data.log, &data.keys[0], data.bodies[3], Some(&response)).is_err());
        let mut bytes = data.checkpoint.clone();
        bytes[136 + position % 4627] ^= flip;
        prop_assert_eq!(data.verify(&bytes, 0, 0), Err(Error::InvalidLogSignature));
        let mut bytes = data.request(2, 3).to_vec();
        let index = bytes.len() - 1 - position % 4627;
        bytes[index] ^= flip;
        prop_assert_eq!(CosignRequest::parse(&bytes).unwrap().verify(&data.log).err(),
            Some(Error::InvalidLogSignature));
    }
}
