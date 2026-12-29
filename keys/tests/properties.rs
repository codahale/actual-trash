#![forbid(unsafe_code)]

#[path = "properties/checkpoint.rs"]
mod checkpoint;
#[path = "properties/client.rs"]
mod client;
#[path = "properties/deployment.rs"]
mod deployment;
pub use support::log;
#[path = "../../messages/tests/support/proptest.rs"]
mod proptest_config;
#[path = "properties/server.rs"]
mod server;
mod support;
#[path = "properties/tlog.rs"]
mod tlog;

use actual_trash_keys::{
    DecapsulationKey1024, Error, Event, Identity, SigningRequest, State, decode_revoke,
    encode_revoke, leaf_hash,
};
use proptest::prelude::*;
use proptest_config::proptest_config;
use support::{HISTORY, REVOKE, check_history, vector::mldsa_sign_with_rnd};
use verified_garbage::mldsa87::SigningKey87;

#[test]
fn lifecycle_and_conflicts() {
    check_history(&[0, 8, 2, 0, 11, 11, 1]);
    check_history(&[1, 7, 9, 10, 4, 3, 5, 11]);
    check_history(&[1, 4, 6, 11]);
    check_history(&[1, 3, 11]);
    check_history(&[11, 0, 1, 11]);
}

#[test]
fn exhaustion_still_allows_revocation() {
    let previous = State::Active {
        seq: u64::MAX,
        ek: None,
        leaf_hash: [0; 64],
    };
    let initial = Event::parse(&HISTORY[1]).unwrap();
    assert_eq!(initial.precheck(Some(&previous)), Err(Error::Conflict));
    assert_eq!(
        initial.verify().unwrap().transition(Some(&previous)),
        Err(Error::Conflict)
    );
    let revoke = Event::parse(&HISTORY[REVOKE]).unwrap();
    assert_eq!(
        revoke.verify().unwrap().transition(Some(&previous)),
        Ok(State::Revoked)
    );
}

fn sequence() -> impl Strategy<Value = u64> {
    prop_oneof![
        Just(0),
        Just(1),
        Just(u64::MAX - 1),
        Just(u64::MAX),
        any::<u64>()
    ]
}

proptest! {
    #![proptest_config(proptest_config(64, file!()))]

    #[test]
    fn identity_text_is_canonical(bytes in any::<[u8; 64]>(), pos in 0..128usize, bad in any::<u8>()) {
        let id = Identity::from_bytes(bytes);
        let mut text = id.to_string();
        prop_assert_eq!(text.len(), 128);
        prop_assert_eq!(text.parse::<Identity>(), Ok(id));
        text.replace_range(pos..pos + 1, &char::from(bad).to_string());
        let parsed = text.parse::<Identity>();
        prop_assert_eq!(parsed.is_ok(), matches!(bad, b'0'..=b'9' | b'a'..=b'f'));
        if let Ok(value) = parsed {
            prop_assert_eq!(value.to_string(), text);
        }
    }

    #[test]
    fn event_history(ops in prop::collection::vec(0..=REVOKE as u8, 1..25)) {
        check_history(&ops);
    }

    #[test]
    fn altered_wire_bytes_fail(index in 0..=REVOKE, offset in any::<usize>(), mask in 1..=255u8) {
        let mut bytes = HISTORY[index].clone();
        let pos = offset % bytes.len();
        bytes[pos] ^= mask;
        prop_assert!(Event::parse(&bytes).and_then(Event::verify).is_err());
    }

    #[test]
    fn sequence_and_hash_precheck(
        previous in sequence(), candidate in sequence(), correct_seq in any::<bool>(),
        hash in any::<[u8; 64]>(), correct_hash in any::<bool>(),
    ) {
        let old = State::Active { seq: previous, ek: None, leaf_hash: hash };
        let mut raw = HISTORY[1].clone();
        let seq = if correct_seq { previous.wrapping_add(1) } else { candidate };
        raw[2593..2601].copy_from_slice(&seq.to_be_bytes());
        raw[2601..2665].copy_from_slice(&hash);
        if !correct_hash {
            raw[2601] ^= 1;
        }
        let event = Event::parse(&raw).unwrap();
        let allowed = u128::from(previous) + 1 == u128::from(seq) && correct_hash;
        prop_assert_eq!(event.precheck(Some(&old)).is_ok(), allowed);
    }
}

proptest! {
    #![proptest_config(proptest_config(16, file!()))]

    #[test]
    fn signed_rotations(
        seed in any::<[u8; 32]>(), kem_seed in any::<[u8; 64]>(), rnd in any::<[u8; 32]>(),
        seq in sequence(), previous_hash in any::<[u8; 64]>(), add_key in any::<bool>(),
    ) {
        let sk = SigningKey87::from_seed(&seed).unwrap();
        let vk = sk.verifying_key();
        let dk = DecapsulationKey1024::from_seed(&kem_seed).unwrap();
        let old = State::Active {
            seq, ek: (!add_key).then(|| Box::new(dk.encapsulation_key().clone())),
            leaf_hash: previous_hash,
        };
        let unchanged = SigningRequest::publish(vk, Some(&old), (!add_key).then_some(&dk));
        prop_assert_eq!(unchanged.err(), Some(Error::Conflict));
        let request = SigningRequest::publish(vk, Some(&old), add_key.then_some(&dk));
        if seq == u64::MAX {
            prop_assert_eq!(request.err(), Some(Error::Conflict));
            return Ok(());
        }
        let request = request.unwrap();
        let signature = mldsa_sign_with_rnd(&sk, request.context(), request.message(), &rnd);
        let bytes = request.finish(&signature).unwrap();
        prop_assert_eq!(&bytes[2593..2601], &(seq + 1).to_be_bytes());
        prop_assert_eq!(&bytes[2601..2665], &previous_hash);
        let event = Event::parse(&bytes).unwrap();
        prop_assert_eq!(event.identity(), Identity::from(vk));
        let next = event.verify().unwrap().transition(Some(&old)).unwrap();
        prop_assert_eq!(next, State::Active {
            seq: seq + 1,
            ek: add_key.then(|| Box::new(dk.encapsulation_key().clone())),
            leaf_hash: leaf_hash(&bytes),
        });
        prop_assert_eq!(event.verify().unwrap().transition(Some(&State::Revoked)), Err(Error::Conflict));
    }

    #[test]
    fn successor_binds_the_exact_signed_event(seed in any::<[u8; 32]>(), rnd in any::<[u8; 32]>()) {
        let sk = SigningKey87::from_seed(&seed).unwrap();
        let vk = sk.verifying_key();
        let dk = DecapsulationKey1024::from_seed(&[5; 64]).unwrap();
        let register = |randomness| {
            let request = SigningRequest::publish(vk, None, None).unwrap();
            let signature = mldsa_sign_with_rnd(&sk, request.context(), request.message(), randomness);
            let bytes = request.finish(&signature).unwrap();
            Event::parse(&bytes).unwrap().verify().unwrap().transition(None).unwrap()
        };
        let a = register(&rnd);
        let mut other = rnd;
        other[0] ^= 1;
        let b = register(&other);
        prop_assert_ne!(&a, &b);
        let request = SigningRequest::publish(vk, Some(&a), Some(&dk)).unwrap();
        let signature = mldsa_sign_with_rnd(&sk, request.context(), request.message(), &[9; 32]);
        let bytes = request.finish(&signature).unwrap();
        let event = Event::parse(&bytes).unwrap();
        prop_assert!(event.verify().unwrap().transition(Some(&a)).is_ok());
        prop_assert_eq!(event.verify().unwrap().transition(Some(&b)), Err(Error::Conflict));
    }

    #[test]
    fn revoke_round_trip(seed in any::<[u8; 32]>(), rnd in any::<[u8; 32]>(), pos in 0..9627usize) {
        let sk = SigningKey87::from_seed(&seed).unwrap();
        let request = SigningRequest::revoke(sk.verifying_key());
        let signature = mldsa_sign_with_rnd(&sk, request.context(), request.message(), &rnd);
        let bytes = request.finish(&signature).unwrap();
        let mut text = encode_revoke(&bytes).unwrap();
        prop_assert_eq!(text.len(), 9627);
        let decoded = decode_revoke(&text).unwrap();
        prop_assert_eq!(decoded.as_bytes(), bytes.as_slice());
        prop_assert_eq!(decoded.identity(), Identity::from(sk.verifying_key()));
        let replacement = if text.as_bytes()[pos] == b'A' { "B" } else { "A" };
        text.replace_range(pos..pos+1, replacement);
        prop_assert!(decode_revoke(&text).is_err());
    }
}
