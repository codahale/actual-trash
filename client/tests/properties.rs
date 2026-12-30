#![forbid(unsafe_code)]

#[path = "../../test-support/fail_read_after.rs"]
mod fail_read_after;
#[path = "../../keys/tests/support/mod.rs"]
pub mod key_events;
#[path = "../../messages/tests/support/layout.rs"]
mod layout;
#[path = "properties/lifecycle.rs"]
mod lifecycle;
#[path = "support/offline.rs"]
pub mod offline;
#[path = "../../test-support/proptest.rs"]
mod proptest_config;

use actual_trash_client::{Error, KeyUse, Messages, Mode, Signers};
use actual_trash_keys::client::{Error as PolicyError, Sender};
use actual_trash_messages::{DecapsulationKey1024, Identity};
use fail_read_after::FailReadAfter;
use key_events::{
    KEYS,
    client::{HISTORY, sync},
};
use offline::{BODY, FILES, FRAME, PEER, STATES, check_message, check_signature, owner, signer};
use proptest::prelude::*;
use proptest_config::proptest_config;
use std::{
    assert_matches,
    io::{self, Cursor, Read, Seek, SeekFrom, Write},
};

proptest! {
    #![proptest_config(proptest_config(64, file!()))]

    #[test]
    fn message_release(input: [u8; 9]) {
        check_message(input);
    }

    #[test]
    fn signature_release(input: [u8; 9]) {
        check_signature(input);
    }

    #[test]
    fn staged_read_faults(at in any::<usize>(), indexed in any::<bool>(), automated in any::<bool>()) {
        let mode = if automated { Mode::Automated } else { Mode::Interactive };
        let view = Messages::new(&STATES[0], [HISTORY.owner], [(HISTORY.peer, &*PEER)], mode, 10, 5);
        let file = &FILES[1];
        let signature = if indexed { &file.indexed } else { &file.flat };
        let message = FailReadAfter::new(&FRAME, at % FRAME.len());
        let body = FailReadAfter::new(&file.body, at % file.body.len());
        for error in [view.decrypt(message, Untouched).unwrap_err(),
            view.verify_reader(Signers::Known, body, signature.as_slice(), Untouched).unwrap_err()] {
            if automated {
                prop_assert!(matches!(error, Error::Rejected));
            } else {
                prop_assert!(matches!(error, Error::Message(actual_trash_messages::Error::Io(_))));
            }
        }
    }

    #[test]
    fn stale_threshold(then in any::<u64>(), now in any::<u64>(), threshold in any::<u64>()) {
        let mut client = offline::receiver();
        sync(&mut client, 0, 1, 401);
        let mut state = client.snapshot().clone();
        state.last_verified_sync_time = Some(then);
        let client = actual_trash_keys::client::Client::restore(&crate::key_events::checkpoints::DATA.log, client.policy().clone(), state).unwrap();
        let view = Messages::new(&client, [HISTORY.owner], [(HISTORY.peer, &*PEER)],
            Mode::Interactive, now, threshold);
        let report = view.authenticate(FRAME.as_slice()).unwrap().report;
        prop_assert_eq!(report.last_verified_sync_time, Some(then));
        prop_assert_eq!(report.stale, now < then || u128::from(now) > u128::from(then) + u128::from(threshold));
        prop_assert_eq!(report.status, Sender::Valid);
    }
}

proptest! {
    #![proptest_config(proptest_config(16, file!()))]

    #[test]
    fn self_delivery_and_deduplication(to_self in prop::collection::vec(any::<bool>(), 0..=20),
        have_key in any::<bool>(), peer_pinned in any::<bool>(), body in prop::collection::vec(any::<u8>(), 0..=4096)) {
        let h = &*HISTORY;
        let mut alice = owner();
        sync(&mut alice, 2, 10, 401);
        let dk = DecapsulationKey1024::from_seed(&KEYS.bytes("kem_seed_0")).unwrap();
        let view = Messages::new(&alice, peer_pinned.then_some(h.peer),
            have_key.then_some((h.owner, &dk)), Mode::Interactive, 10, 5);
        let ids: Vec<_> = to_self.iter().map(|&myself| if myself {h.owner} else {h.peer}).collect();
        let ok = !ids.is_empty() && (!ids.contains(&h.owner) || have_key)
            && (!ids.contains(&h.peer) || peer_pinned);
        let mut encrypted = Vec::new();
        let result = view.encrypt(signer(), &ids, body.as_slice(), &mut encrypted);
        prop_assert_eq!(result.is_ok(), ok);
        if !ok {
            prop_assert!(encrypted.is_empty());
            return Ok(());
        }
        // The underlying protocol rejects duplicate targets. Each distinct
        // recipient must also be able to open the very same ciphertext.
        let bob = Messages::new(&STATES[0], [h.owner], [(h.peer, &*PEER)], Mode::Interactive, 10, 5);
        for (id, messages) in [(h.owner, view), (h.peer, bob)] {
            let mut copy = Vec::new();
            let result = messages.decrypt(encrypted.as_slice(), &mut copy);
            prop_assert_eq!(result.is_ok(), ids.contains(&id));
            if let Ok(out) = result {
                prop_assert_eq!(out.report.receiver, Some((id, KeyUse::Active)));
                prop_assert_eq!(&copy, &body);
            } else {
                prop_assert!(copy.is_empty());
            }
        }
    }

    #[test]
    fn direct_signer_is_independent_of_contacts(known in any::<bool>(), direct in any::<bool>(),
        wrong in any::<bool>(), indexed in any::<bool>(), state in 0usize..4) {
        let messages = Messages::new(&STATES[state], known.then_some(HISTORY.owner), [], Mode::Interactive, 10, 5);
        let chosen = if !direct { Signers::Known } else if wrong { Signers::Only(HISTORY.peer) }
            else { Signers::Only(HISTORY.owner) };
        let file = &FILES[0];
        let signature = if indexed { &file.indexed } else { &file.flat };
        let result = messages.verify(chosen, io::empty(), signature.as_slice());
        if !(if direct { !wrong } else { known }) {
            prop_assert!(matches!(result, Err(Error::Message(actual_trash_messages::Error::InvalidSignature))));
        } else if state >= 2 {
            prop_assert!(matches!(result, Err(Error::Revoked(id)) if id == HISTORY.owner));
        } else {
            prop_assert_eq!(result.unwrap().report.status, [Sender::Valid, Sender::Unchecked][state]);
        }
    }
}

// Panics on any interaction, including a seek to discover length or a flush.
struct Untouched;
impl Read for Untouched {
    fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
        panic!("read before policy")
    }
}
impl Seek for Untouched {
    fn seek(&mut self, _: SeekFrom) -> io::Result<u64> {
        panic!("seek before policy")
    }
}
impl Write for Untouched {
    fn write(&mut self, _: &[u8]) -> io::Result<usize> {
        panic!("write before policy")
    }
    fn flush(&mut self) -> io::Result<()> {
        panic!("flush before policy")
    }
}

#[test]
fn revoked_index_is_checked_before_file_access_or_range_validation() {
    let messages = Messages::new(&STATES[2], [HISTORY.owner], [], Mode::Interactive, 10, 5);
    let sig = FILES[1].indexed.as_slice();
    let known = Signers::Known;
    for err in [
        messages.verify(known, Untouched, sig).unwrap_err(),
        messages
            .verify_reader(known, Untouched, sig, Untouched)
            .unwrap_err(),
        messages
            .verify_stream(known, Untouched, sig, Untouched)
            .unwrap_err(),
        messages
            .verify_range(
                known,
                Untouched,
                Cursor::new(sig),
                u64::MAX,
                None,
                Untouched,
            )
            .unwrap_err(),
        messages
            .verified_reader(known, Untouched, Cursor::new(sig))
            .err()
            .unwrap(),
    ] {
        assert_matches!(err, Error::Revoked(id) if id == HISTORY.owner);
    }
    let mut corrupt = sig.to_vec();
    corrupt[actual_trash_messages::FLAT_SIGNATURE_SIZE + 8] ^= 1;
    assert_matches!(
        messages.verify_stream(known, Untouched, corrupt.as_slice(), Untouched),
        Err(Error::Message(
            actual_trash_messages::Error::InvalidSignature
        ))
    );
}

#[test]
fn revoked_only_after_flat_or_trailer_verification() {
    let messages = Messages::new(
        &STATES[2],
        [HISTORY.owner],
        [(HISTORY.peer, &*PEER)],
        Mode::Interactive,
        10,
        5,
    );
    let file = &FILES[1];
    let flat = file.flat.as_slice();
    let verified = messages.verify_reader(Signers::Known, file.body.as_slice(), flat, Untouched);
    assert_matches!(verified, Err(Error::Revoked(id)) if id == HISTORY.owner);
    let invalid = messages.verify_reader(
        Signers::Known,
        &file.body[..file.body.len() - 1],
        flat,
        Untouched,
    );
    assert_matches!(
        invalid,
        Err(Error::Message(
            actual_trash_messages::Error::InvalidSignature
        ))
    );
    let mut frame = FRAME.clone();
    *frame.last_mut().unwrap() ^= 1;
    for err in [
        messages.authenticate(frame.as_slice()).unwrap_err(),
        messages.decrypt(frame.as_slice(), Untouched).unwrap_err(),
        messages.decrypt_reader(Cursor::new(&frame)).unwrap_err(),
    ] {
        assert_matches!(
            err,
            Error::Message(actual_trash_messages::Error::InvalidMessage)
        );
    }
    assert_matches!(
        messages.decrypt(FRAME.as_slice(), Untouched),
        Err(Error::Revoked(_))
    );
}

#[test]
fn outgoing_policy_precedes_input_and_output() {
    let h = &*HISTORY;
    let mut alice = owner();
    let view = Messages::new(&alice, [h.peer], [], Mode::Interactive, 10, 5);
    assert_matches!(
        view.encrypt(signer(), &[h.peer], Untouched, Untouched),
        Err(Error::Policy(PolicyError::Unchecked))
    );
    sync(&mut alice, 2, 10, 401);
    let view = Messages::new(&alice, [h.peer], [], Mode::Interactive, 10, 5);
    assert_matches!(
        view.encrypt(signer(), &[h.owner], Untouched, Untouched),
        Err(Error::Policy(PolicyError::NoEncryptionKey))
    );
    let stranger = Identity::from_bytes([99; 64]);
    assert_matches!(
        view.encrypt(signer(), &[stranger], Untouched, Untouched),
        Err(Error::UnknownContact(id)) if id == stranger
    );
    sync(&mut alice, 4, 11, 401);
    let view = Messages::new(&alice, [h.peer], [], Mode::Interactive, 11, 5);
    for err in [
        view.encrypt(signer(), &[h.peer], Untouched, Untouched)
            .unwrap_err(),
        view.sign(signer(), Untouched).unwrap_err(),
        view.sign_indexed(signer(), Untouched, Untouched)
            .unwrap_err(),
    ] {
        assert_matches!(err, Error::Policy(PolicyError::OwnStateMismatch));
    }
    alice.review(h.owner, 3).unwrap();
    alice.import_revoke(&h.entries[7]).unwrap();
    let view = Messages::new(&alice, [h.peer], [], Mode::Interactive, 11, 5);
    assert_matches!(
        view.encrypt(signer(), &[h.peer], Untouched, Untouched),
        Err(Error::Policy(PolicyError::Revoked))
    );
}

#[test]
fn seekable_rejection_never_reads_a_chunk() {
    struct Framing(Cursor<&'static [u8]>);
    impl Seek for Framing {
        fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
            self.0.seek(pos)
        }
    }
    impl Read for Framing {
        fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
            let start = self.0.position() as usize;
            let n = self.0.read(bytes)?;
            assert!(
                start + n <= layout::header_len(layout::MIN_PADDED_RECIPIENTS)
                    || start >= FRAME.len() - layout::TRAILER
            );
            Ok(n)
        }
    }
    for (index, mode) in [
        (2, Mode::Interactive),
        (3, Mode::Automated),
        (1, Mode::Automated),
    ] {
        let view = Messages::new(
            &STATES[index],
            [HISTORY.owner],
            [(HISTORY.peer, &*PEER)],
            mode,
            10,
            5,
        );
        let result = view.decrypt_reader(Framing(Cursor::new(&FRAME)));
        match mode {
            Mode::Interactive => assert!(matches!(result, Err(Error::Revoked(_)))),
            Mode::Automated => assert!(matches!(result, Err(Error::Rejected))),
        }
    }
}

#[test]
fn matching_final_key_still_requires_review_of_each_rotation() {
    let h = &*HISTORY;
    let mut alice = owner();
    sync(&mut alice, 1, 10, 401);
    sync(&mut alice, 7, 11, 401);
    alice.review(h.owner, 3).unwrap();
    let dk = DecapsulationKey1024::from_seed(&KEYS.bytes("kem_seed_0")).unwrap();
    for index in [5, 6] {
        let view = Messages::new(&alice, [h.peer], [(h.owner, &dk)], Mode::Interactive, 11, 5);
        for id in [h.owner, h.peer] {
            assert_matches!(
                view.encrypt(signer(), &[id], Untouched, Untouched),
                Err(Error::Policy(PolicyError::OwnStateMismatch))
            );
        }
        assert!(matches!(
            view.sign(signer(), Untouched),
            Err(Error::Policy(PolicyError::OwnStateMismatch))
        ));
        alice.review(h.owner, index).unwrap();
    }
    let view = Messages::new(&alice, [h.peer], [(h.owner, &dk)], Mode::Interactive, 11, 5);
    assert!(
        view.encrypt(signer(), &[h.owner, h.peer], io::empty(), io::sink())
            .is_ok()
    );
    assert!(view.sign(signer(), io::empty()).is_ok());
}

#[cfg(feature = "store")]
#[path = "support/local.rs"]
pub mod local;

#[cfg(feature = "store")]
#[path = "support/store.rs"]
pub mod store;

#[cfg(feature = "store")]
proptest! {
    #![proptest_config(proptest_config(16, file!()))]

    #[test]
    fn stored_records(input in prop::collection::vec(any::<u8>(), 1..128)) {
        store::check_records(&input);
    }

    #[test]
    fn stored_recovery(ops in prop::collection::vec(any::<u8>(), 1..=12)) {
        store::check_recovery(&ops);
    }

    #[test]
    fn local_records(data in prop::collection::vec(any::<u8>(), 1..=256)) {
        local::check_records(&data);
    }

    #[test]
    fn local_lifecycle(ops in prop::collection::vec(any::<u8>(), 1..=12)) {
        local::check_lifecycle(&ops);
    }
}
