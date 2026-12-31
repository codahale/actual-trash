#[path = "../../../test-support/fail_read_after.rs"]
mod fail_read_after;
#[path = "../../../messages/tests/support/layout.rs"]
mod layout;
#[path = "vectors.rs"]
mod vectors;

use super::proptest_config::proptest_config;
use super::{Error as PolicyError, Status, offline};
use crate::{Error, KeyUse, Messages, Mode, Observation, Sender, Signers};
use actual_trash_messages::Identity;
use fail_read_after::FailReadAfter;
use offline::{BODY, FILES, FRAME, Fixture, HISTORY, KEYS, check_message, check_signature, signer};
use proptest::prelude::*;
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
    fn staged_read_faults(
        at in any::<usize>(),
        indexed in any::<bool>(),
        automated in any::<bool>(),
    ) {
        let mode = if automated { Mode::Automated } else { Mode::Interactive };
        let client = offline::state(0, true, true);
        let view = Messages::new(&client, mode, || Some(10), 5);
        let file = &FILES[1];
        let signature = if indexed { &file.indexed } else { &file.flat };
        let message = FailReadAfter::new(&FRAME, at % FRAME.len());
        let body = FailReadAfter::new(&file.body, at % file.body.len());
        for error in [
            view.decrypt(None, message, unexpected_output).unwrap_err(),
            view.verify_reader(Signers::Known, body, signature.as_slice(), unexpected_output).unwrap_err(),
        ] {
            if automated {
                prop_assert!(matches!(error, Error::Rejected));
            } else {
                prop_assert!(matches!(error, Error::Message(actual_trash_messages::Error::Io(_))));
            }
        }
    }

    #[test]
    fn stale_threshold(then in any::<u64>(), now in any::<u64>(), threshold in any::<u64>()) {
        thread_local! {
            static NOW: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
        }
        NOW.set(now);
        let mut client = Fixture::new(HISTORY.peer, Some(2));
        client.store.update(|p| {
            let f = &mut p.contacts.get_mut(&HISTORY.owner).unwrap().freshness;
            f.local = Some(then);
            f.observed = Some(then);
            Ok(())
        }).unwrap();
        let view = Messages::new(&client, Mode::Interactive, || Some(NOW.get()), threshold);
        let report = view.authenticate(None, FRAME.as_slice()).unwrap().report;
        prop_assert_eq!(report.last_verified_sync_time, Some(then));
        let cutoff = u128::from(then) + u128::from(threshold);
        prop_assert_eq!(report.stale, now < then || u128::from(now) > cutoff);
        prop_assert_eq!(report.status, Sender::Valid);
    }
}

proptest! {
    #![proptest_config(proptest_config(16, file!()))]

    #[test]
    fn self_delivery_and_deduplication(
        to_self in prop::collection::vec(any::<bool>(), 0..=20),
        have_key in any::<bool>(),
        peer_pinned in any::<bool>(),
        body in prop::collection::vec(any::<u8>(), 0..=4096),
    ) {
        let h = &*HISTORY;
        let mut alice = Fixture::new(h.owner, Some(2));
        if !have_key {
            let key = alice.owners()[&h.owner].receiver_keys().next().unwrap().0.clone();
            alice.store.discard_receiver(h.owner, &key).unwrap();
        }
        if !peer_pinned {
            alice.store.remove_contact("contact", h.peer).unwrap();
        }
        let view = Messages::new(&alice, Mode::Interactive, || Some(10), 5);
        let ids: Vec<_> = to_self.iter()
            .map(|&myself| if myself { h.owner } else { h.peer })
            .collect();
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
        let recipient = offline::state(0, true, true);
        let bob = Messages::new(&recipient, Mode::Interactive, || Some(10), 5);
        for (id, messages) in [(h.owner, view), (h.peer, bob)] {
            let mut copy = Vec::new();
            let result = messages.decrypt(None, encrypted.as_slice(), |_| Ok(&mut copy));
            prop_assert_eq!(result.is_ok(), ids.contains(&id));
            if let Ok(out) = result {
                prop_assert_eq!(out.report.receiver, Some((id, KeyUse::Current)));
                prop_assert_eq!(&copy, &body);
            } else {
                prop_assert!(copy.is_empty());
            }
        }
    }

    #[test]
    fn direct_signer_is_independent_of_contacts(
        known in any::<bool>(),
        direct in any::<bool>(),
        wrong in any::<bool>(),
        indexed in any::<bool>(),
        state in 0usize..4,
    ) {
        let client = offline::state(state, known, true);
        let messages = Messages::new(&client, Mode::Interactive, || Some(10), 5);
        let chosen = if !direct {
            Signers::Known
        } else if wrong {
            Signers::Only(HISTORY.peer)
        } else {
            Signers::Only(HISTORY.owner)
        };
        let file = &FILES[0];
        let signature = if indexed { &file.indexed } else { &file.flat };
        let result = messages.verify(chosen, io::empty(), signature.as_slice());
        let selected = if direct { !wrong } else { known };
        if !selected {
            prop_assert!(matches!(
                result,
                Err(Error::Message(actual_trash_messages::Error::InvalidSignature))
            ));
        } else if state >= 2 {
            prop_assert!(matches!(result, Err(Error::Revoked(id)) if id == HISTORY.owner));
        } else {
            let expected = if state == 0 && known { Sender::Valid } else { Sender::Unchecked };
            prop_assert_eq!(result.unwrap().report.status, expected);
        }
    }
}

// Panics on any read, write or flush.
struct Untouched;
impl Read for Untouched {
    fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
        panic!("read before policy")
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

fn unexpected_output(_: &crate::Report) -> Result<Untouched, Error> {
    panic!("writer requested without an authorized signer")
}

#[test]
fn revoked_self_delivery_is_rejected_with_the_receiver_key_still_present() {
    let me = HISTORY.owner;
    let mut client = Fixture::new(me, Some(2));
    let messages = Messages::new(&client, Mode::Interactive, || Some(10), 5);
    let mut frame = Vec::new();
    let sent = messages
        .encrypt(signer(), &[me], BODY.as_slice(), &mut frame)
        .unwrap();
    assert_eq!(sent.report.signer, me);
    let received = messages.authenticate(None, frame.as_slice()).unwrap();
    assert_eq!(received.report.receiver, Some((me, KeyUse::Current)));

    client.store.import_revoke(&HISTORY.entries[8]).unwrap();
    assert!(client.owners()[&me].receiver_keys().next().is_some());
    for mode in [Mode::Interactive, Mode::Automated] {
        let messages = Messages::new(&client, mode, || Some(10), 5);
        for error in [
            messages
                .decrypt(None, frame.as_slice(), unexpected_output)
                .unwrap_err(),
            messages.authenticate(None, frame.as_slice()).unwrap_err(),
            messages
                .decrypt_reader(None, Cursor::new(&frame))
                .unwrap_err(),
        ] {
            match mode {
                Mode::Interactive => assert_matches!(error, Error::Revoked(id) if id == me),
                Mode::Automated => assert_matches!(error, Error::Rejected),
            }
        }
    }
}

#[test]
fn revoked_index_is_checked_before_reading_file_bytes() {
    let client = offline::state(2, true, true);
    let messages = Messages::new(&client, Mode::Interactive, || Some(10), 5);
    let sig = FILES[1].indexed.as_slice();
    let known = Signers::Known;
    for err in [
        messages.verify(known, Untouched, sig).unwrap_err(),
        messages
            .verify_reader(known, Untouched, sig, unexpected_output)
            .unwrap_err(),
        messages
            .verify_stream(known, Untouched, sig, unexpected_output)
            .unwrap_err(),
    ] {
        assert_matches!(err, Error::Revoked(id) if id == HISTORY.owner);
    }
    let mut corrupt = sig.to_vec();
    corrupt[actual_trash_messages::FLAT_SIGNATURE_SIZE + 8] ^= 1;
    assert_matches!(
        messages.verify_stream(known, Untouched, corrupt.as_slice(), unexpected_output),
        Err(Error::Message(
            actual_trash_messages::Error::InvalidSignature
        ))
    );
}

#[test]
fn indexed_range_lengths_precede_revocation_but_bounds_and_leaf_reads_follow_it() {
    struct SeekOnly(Cursor<&'static [u8]>);
    impl Seek for SeekOnly {
        fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
            self.0.seek(pos)
        }
    }
    impl Read for SeekOnly {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            panic!("read file data before policy")
        }
    }

    let client = offline::state(2, true, true);
    let messages = Messages::new(&client, Mode::Interactive, || Some(10), 5);
    let body = FILES[1].body.as_slice();
    let sig = FILES[1].indexed.as_slice();
    let mut long_index = sig.to_vec();
    long_index.push(0);
    for (file, index, valid) in [
        (&body[..body.len() - 1], sig, false),
        (body, &sig[..sig.len() - 1], false),
        (body, long_index.as_slice(), false),
        (body, sig, true),
    ] {
        let file = || SeekOnly(Cursor::new(file));
        let range = |offset| {
            messages
                .verify_range(
                    Signers::Known,
                    file(),
                    Cursor::new(index),
                    offset,
                    None,
                    unexpected_output,
                )
                .unwrap_err()
        };
        for error in [
            range(0),
            range(u64::MAX),
            messages
                .verified_reader(Signers::Only(HISTORY.owner), file(), Cursor::new(index))
                .err()
                .unwrap(),
        ] {
            if valid {
                assert_matches!(error, Error::Revoked(id) if id == HISTORY.owner);
            } else {
                assert_matches!(
                    error,
                    Error::Message(actual_trash_messages::Error::InvalidSignature)
                );
            }
        }
    }
}

#[test]
fn indexed_output_gets_the_signer_warning_even_on_late_failure() {
    let file = &FILES[1];
    let mut corrupt = file.body.clone();
    *corrupt.last_mut().unwrap() ^= 1;
    let sig = file.indexed.as_slice();
    for range in [false, true] {
        let client = offline::state(1, true, true);
        let messages = Messages::new(&client, Mode::Interactive, || Some(100), 5);
        let mut bytes = Vec::new();
        let writer = &mut bytes;
        let mut warned = false;
        let output = |info: &crate::Report| {
            assert_eq!(info.signer, HISTORY.owner);
            assert_eq!(info.status, Sender::Unchecked);
            warned = true;
            Ok(writer)
        };
        let result = if range {
            messages.verify_range(
                Signers::Known,
                Cursor::new(&corrupt),
                Cursor::new(sig),
                0,
                None,
                output,
            )
        } else {
            messages.verify_stream(Signers::Known, corrupt.as_slice(), sig, output)
        };
        assert_matches!(
            result,
            Err(Error::Message(
                actual_trash_messages::Error::InvalidSignature
            ))
        );
        assert!(warned);
        assert_eq!(bytes, &file.body[..actual_trash_messages::CHUNK_SIZE]);

        // A short writer accepts only the start of the first verified leaf.
        let client = offline::state(0, true, true);
        let messages = Messages::new(&client, Mode::Automated, || Some(100), 5);
        let mut bytes = [0; 3];
        let writer = bytes.as_mut_slice();
        let mut warned = false;
        let output = |info: &crate::Report| {
            assert_eq!(info.status, Sender::Valid);
            assert!(info.stale);
            warned = true;
            Ok(writer)
        };
        let result = if range {
            messages.verify_range(
                Signers::Known,
                Cursor::new(&file.body),
                Cursor::new(sig),
                0,
                None,
                output,
            )
        } else {
            messages.verify_stream(Signers::Known, file.body.as_slice(), sig, output)
        };
        assert_matches!(result, Err(Error::Rejected));
        assert!(warned);
        assert_eq!(bytes, file.body[..3]);
    }
}

fn assert_indexed_refusal(messages: &Messages<'_>, check: impl Fn(&crate::Report)) {
    let file = &FILES[1];
    let sig = file.indexed.as_slice();
    let mut calls = 0;
    let mut reject = |info: &crate::Report| -> Result<Untouched, Error> {
        assert_eq!(info.signer, HISTORY.owner);
        check(info);
        calls += 1;
        Err(Error::Rejected)
    };
    assert_matches!(
        messages.verify_stream(Signers::Known, Untouched, sig, &mut reject),
        Err(Error::Rejected)
    );
    assert_matches!(
        messages.verify_range(
            Signers::Known,
            Cursor::new(&file.body),
            Cursor::new(sig),
            u64::MAX,
            None,
            reject
        ),
        Err(Error::Rejected)
    );
    assert_eq!(calls, 2);
}

#[test]
fn indexed_output_can_refuse_before_file_reads_or_range_bounds() {
    let client = offline::state(1, true, true);
    let messages = Messages::new(&client, Mode::Interactive, || Some(10), 5);
    assert_indexed_refusal(&messages, |info| assert_eq!(info.status, Sender::Unchecked));
    let automated = Messages::new(&client, Mode::Automated, || Some(10), 5);
    assert_matches!(
        automated.verify_stream(
            Signers::Known,
            Untouched,
            FILES[1].indexed.as_slice(),
            unexpected_output
        ),
        Err(Error::Rejected)
    );
}

#[test]
fn indexed_output_can_refuse_stale_or_not_fresh_signers() {
    let mut client = Fixture::new(HISTORY.peer, Some(2));
    for (status, threshold, stale) in [
        (Status::Verified, 4, true),
        (Status::StaleCheckpoint, 5, false),
    ] {
        client
            .store
            .update(|p| {
                p.contacts.get_mut(&HISTORY.owner).unwrap().freshness.status = Some(status);
                Ok(())
            })
            .unwrap();
        let messages = Messages::new(&client, Mode::Interactive, || Some(15), threshold);
        assert_indexed_refusal(&messages, |info| {
            assert_eq!(info.status, Sender::Valid);
            assert_eq!(info.last_verified_sync_time, Some(10));
            assert_eq!(info.freshness, Some(status));
            assert_eq!(info.stale, stale);
        });
    }
}

#[test]
fn staged_output_can_refuse_an_unchecked_signer() {
    let client = offline::state(1, true, true);
    let messages = Messages::new(&client, Mode::Interactive, || Some(10), 5);
    let reject = |info: &crate::Report| -> Result<Untouched, Error> {
        assert_eq!(info.status, Sender::Unchecked);
        Err(Error::Rejected)
    };
    assert_matches!(
        messages.decrypt(None, FRAME.as_slice(), reject),
        Err(Error::Rejected)
    );
    let file = &FILES[1];
    for signature in [&file.flat, &file.indexed] {
        assert_matches!(
            messages.verify_reader(
                Signers::Known,
                file.body.as_slice(),
                signature.as_slice(),
                reject
            ),
            Err(Error::Rejected)
        );
    }
}

#[test]
fn revoked_only_after_flat_or_trailer_verification() {
    let client = offline::state(2, true, true);
    let messages = Messages::new(&client, Mode::Interactive, || Some(10), 5);
    let file = &FILES[1];
    let flat = file.flat.as_slice();
    let verified = messages.verify_reader(
        Signers::Known,
        file.body.as_slice(),
        flat,
        unexpected_output,
    );
    assert_matches!(verified, Err(Error::Revoked(id)) if id == HISTORY.owner);
    let invalid = messages.verify_reader(
        Signers::Known,
        &file.body[..file.body.len() - 1],
        flat,
        unexpected_output,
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
        messages.authenticate(None, frame.as_slice()).unwrap_err(),
        messages
            .decrypt(None, frame.as_slice(), unexpected_output)
            .unwrap_err(),
        messages
            .decrypt_reader(None, Cursor::new(&frame))
            .unwrap_err(),
    ] {
        assert_matches!(
            err,
            Error::Message(actual_trash_messages::Error::InvalidMessage)
        );
    }
    assert_matches!(
        messages.decrypt(None, FRAME.as_slice(), unexpected_output),
        Err(Error::Revoked(_))
    );
}

#[test]
fn outgoing_policy_precedes_input_and_output() {
    let h = &*HISTORY;
    let alice = Fixture::new(h.owner, None);
    let view = Messages::new(&alice, Mode::Interactive, || Some(10), 5);
    assert_matches!(
        view.encrypt(signer(), &[h.peer], Untouched, Untouched),
        Err(Error::Policy(PolicyError::Restricted))
    );
    let mut alice = Fixture::new(h.owner, Some(2));
    let key = alice.owners()[&h.owner]
        .receiver_keys()
        .next()
        .unwrap()
        .0
        .clone();
    alice.store.discard_receiver(h.owner, &key).unwrap();
    let view = Messages::new(&alice, Mode::Interactive, || Some(10), 5);
    assert_matches!(
        view.encrypt(signer(), &[h.owner], Untouched, Untouched),
        Err(Error::Policy(PolicyError::MissingReceiver))
    );
    let stranger = Identity::from_bytes([99; 64]);
    assert_matches!(
        view.encrypt(signer(), &[stranger], Untouched, Untouched),
        Err(Error::UnknownContact(id)) if id == stranger
    );
    let alice = Fixture::new(h.owner, Some(4));
    let view = Messages::new(&alice, Mode::Interactive, || Some(11), 5);
    for err in [
        view.encrypt(signer(), &[h.peer], Untouched, Untouched)
            .unwrap_err(),
        view.sign(signer(), Untouched).unwrap_err(),
        view.sign_indexed(signer(), Untouched, Untouched)
            .unwrap_err(),
    ] {
        assert_matches!(err, Error::Policy(PolicyError::Restricted));
    }
    let mut alice = Fixture::new(h.owner, Some(2));
    alice.store.import_revoke(&h.entries[7]).unwrap();
    let view = Messages::new(&alice, Mode::Interactive, || Some(11), 5);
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
        let client = offline::state(index, true, true);
        let view = Messages::new(&client, mode, || Some(10), 5);
        let result = view.decrypt_reader(None, Framing(Cursor::new(&FRAME)));
        match mode {
            Mode::Interactive => assert!(matches!(result, Err(Error::Revoked(_)))),
            Mode::Automated => assert!(matches!(result, Err(Error::Rejected))),
        }
    }
}

#[test]
fn signer_cannot_switch_keys_after_owner_checks() {
    use actual_trash_identity::{SignError, Signer, SigningKey87, VerifyingKey87};
    use std::cell::Cell;

    struct Device {
        first: SigningKey87,
        other: SigningKey87,
        queried: Cell<bool>,
    }

    impl Signer for Device {
        fn verifying_key(&self) -> &VerifyingKey87 {
            if self.queried.replace(true) {
                self.other.verifying_key()
            } else {
                self.first.verifying_key()
            }
        }

        fn try_sign(
            &self,
            message: &[u8],
            context: &[u8],
        ) -> Result<Box<[u8; VerifyingKey87::SIGNATURE_SIZE]>, SignError> {
            self.other.try_sign(message, context)
        }
    }

    let device = Device {
        first: SigningKey87::from_seed(&KEYS.bytes("mldsa_seed")).unwrap(),
        other: SigningKey87::from_seed(&[99; 32]).unwrap(),
        queried: Cell::new(false),
    };
    let fixture = Fixture::new(HISTORY.owner, Some(2));
    let view = Messages::new(&fixture, Mode::Interactive, || Some(12), 10);
    let file = b"file".as_slice();
    assert!(view.sign(&device, file).is_err());
    device.queried.set(false);
    let mut output = Vec::new();
    assert!(view.sign_indexed(&device, file, &mut output).is_err());
    assert!(output.is_empty());
    device.queried.set(false);
    assert!(
        view.encrypt(&device, &[HISTORY.owner], file, &mut output)
            .is_err()
    );
    assert!(!output.is_empty()); // Reached EOF signing after the policy check.
}

#[test]
fn matching_final_key_cannot_resolve_unrecognized_occurrences() {
    let h = &*HISTORY;
    let mut alice = Fixture::new(h.owner, Some(7));
    let owner = &alice.owners()[&h.owner];
    assert_eq!(owner.receiver_keys().next().unwrap().1, KeyUse::Current);
    assert_eq!(
        owner.unresolved.iter().map(|(i, _)| *i).collect::<Vec<_>>(),
        [3, 4, 5, 6]
    );
    // Model a trusted backup containing the original authorizations.
    let mut trusted = Fixture::new(h.owner, Some(7));
    trusted
        .store
        .update(|p| {
            let known = p.owners.get_mut(&h.owner).unwrap();
            for flags in known.publications.values_mut() {
                flags.authorized = true;
            }
            known.unresolved.clear();
            Ok(())
        })
        .unwrap();
    let backup = trusted.export_authorizations(h.owner).unwrap();
    assert_eq!(
        alice.store.import_authorizations(h.owner, &backup).unwrap(),
        4
    );
    for index in 3..=6 {
        let view = Messages::new(&alice, Mode::Interactive, || Some(11), 5);
        for id in [h.owner, h.peer] {
            assert_matches!(
                view.encrypt(signer(), &[id], Untouched, Untouched),
                Err(Error::Policy(PolicyError::Restricted))
            );
        }
        assert_matches!(
            view.sign(signer(), Untouched),
            Err(Error::Policy(PolicyError::Restricted))
        );
        // One independently resolved occurrence. No user acknowledgement
        // can clear a remaining occurrence, even with the final key in hand.
        alice
            .store
            .update(|p| {
                let owner = p.owners.get_mut(&h.owner).unwrap();
                assert_eq!(owner.unresolved.pop_first().unwrap().0, index);
                Ok(())
            })
            .unwrap();
    }
    let view = Messages::new(&alice, Mode::Interactive, || Some(11), 5);
    assert!(
        view.encrypt(signer(), &[h.owner, h.peer], io::empty(), io::sink())
            .is_ok()
    );
    assert!(view.sign(signer(), io::empty()).is_ok());
}

#[test]
fn explicit_selection_and_retained_receiver_keys() {
    let h = &*HISTORY;
    let untracked = offline::state(0, false, true);
    let view = Messages::new(&untracked, Mode::Interactive, || Some(11), 5);
    assert_matches!(
        view.authenticate(Some(&[]), Untouched),
        Err(Error::Rejected)
    );
    assert!(view.authenticate(None, FRAME.as_slice()).is_err());
    let out = view
        .authenticate(Some(&[h.owner]), FRAME.as_slice())
        .unwrap();
    assert_eq!(out.report.status, Sender::Unchecked);
    let no_key = offline::state(0, true, false);
    let view = Messages::new(&no_key, Mode::Interactive, || Some(11), 5);
    assert_matches!(
        view.decrypt(None, Untouched, unexpected_output),
        Err(Error::Rejected)
    );
    let revoked = offline::state(2, false, true);
    let automated = Messages::new(&revoked, Mode::Automated, || Some(11), 5);
    assert_matches!(
        automated.authenticate(Some(&[h.owner]), Untouched),
        Err(Error::Rejected)
    );
    let interactive = Messages::new(&revoked, Mode::Interactive, || Some(11), 5);
    assert_matches!(
        interactive.decrypt(Some(&[h.owner]), FRAME.as_slice(), unexpected_output),
        Err(Error::Revoked(id)) if id == h.owner
    );
    for (size, usage) in [
        (None, KeyUse::Pending),
        (Some(2), KeyUse::Current),
        (Some(8), KeyUse::Retired),
    ] {
        let bob = Fixture::new(h.peer, size);
        let view = Messages::new(&bob, Mode::Interactive, || Some(11), 5);
        let mut copy = Vec::new();
        assert!(
            view.decrypt(Some(&[h.peer]), FRAME.as_slice(), unexpected_output)
                .is_err()
        );
        let out = view
            .decrypt(None, FRAME.as_slice(), |_| Ok(&mut copy))
            .unwrap();
        assert_eq!(out.report.receiver, Some((h.peer, usage)));
        assert_eq!(copy, *BODY);
    }
}

#[test]
fn local_alias_never_falls_back_to_contact_coverage() {
    let h = &*HISTORY;
    let mut alice = Fixture::new(h.owner, Some(2));
    alice.store.pin_contact("second", h.peer).unwrap();
    let peers = [alice.contacts()["contact"], alice.contacts()["second"]];
    let view = Messages::new(&alice, Mode::Interactive, || Some(11), 5);
    let out = view
        .encrypt(signer(), &peers, io::empty(), io::sink())
        .unwrap();
    assert_eq!(out.report.participants.len(), 1);

    alice.store.register_own(h.peer).unwrap();
    let view = Messages::new(&alice, Mode::Interactive, || Some(11), 5);
    assert_matches!(
        view.encrypt(signer(), &peers, Untouched, Untouched),
        Err(Error::Policy(PolicyError::Restricted))
    );

    let bob = Fixture::new(h.peer, Some(2));
    alice
        .store
        .update(|p| {
            p.owners.insert(h.peer, bob.owners()[&h.peer].clone());
            Ok(())
        })
        .unwrap();
    let view = Messages::new(&alice, Mode::Interactive, || Some(11), 5);
    assert!(
        view.encrypt(signer(), &peers, io::empty(), io::sink())
            .is_ok()
    );
    let ek = bob.owners()[&h.peer].receiver_keys().next().unwrap().0;
    alice.store.discard_receiver(h.peer, ek).unwrap();
    assert!(
        alice
            .contact(h.peer)
            .unwrap()
            .entry
            .as_ref()
            .unwrap()
            .key
            .is_some()
    );
    let view = Messages::new(&alice, Mode::Interactive, || Some(11), 5);
    for id in peers {
        assert_matches!(
            view.encrypt(signer(), &[h.owner, id], Untouched, Untouched),
            Err(Error::Policy(PolicyError::MissingReceiver))
        );
    }
}

#[test]
fn freshness_uses_signed_time_and_requires_reliable_local_clock() {
    let mut bob = Fixture::new(HISTORY.peer, Some(2));
    bob.store
        .update(|p| {
            let f = &mut p.contacts.get_mut(&HISTORY.owner).unwrap().freshness;
            f.observed = Some(900);
            f.local = Some(1020);
            f.status = Some(Status::StaleCheckpoint);
            let own = &mut p.owners.get_mut(&HISTORY.peer).unwrap().audit.freshness;
            own.observed = Some(1040);
            own.local = Some(1040);
            Ok(())
        })
        .unwrap();
    let reopened = bob.reopen();
    let report = |clock, threshold| {
        Messages::new(&reopened, Mode::Interactive, clock, threshold)
            .authenticate(None, FRAME.as_slice())
            .unwrap()
            .report
    };
    let r = report(|| Some(1050), 150);
    assert_eq!(r.freshness, Some(Status::StaleCheckpoint));
    assert_eq!(r.last_verified_sync_time, Some(900));
    assert!(!r.stale);
    let r = report(|| Some(1050), 149);
    assert!(r.stale);
    assert_eq!(
        r.participants,
        [Observation {
            id: HISTORY.peer,
            status: Some(Status::Verified),
            stale: false,
        }]
    );
    assert!(report(|| Some(1019), 150).stale);
    assert!(report(|| None, 150).stale);
}

struct OnRead<R, F> {
    reader: R,
    first: Option<F>,
}

impl<R: Read, F: FnOnce()> Read for OnRead<R, F> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if let Some(f) = self.first.take() {
            f();
        }
        self.reader.read(buf)
    }
}

impl<R: Seek, F> Seek for OnRead<R, F> {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        self.reader.seek(pos)
    }
}

#[test]
fn operation_and_open_reader_keep_their_original_snapshot() {
    use std::cell::Cell;
    thread_local! {
        static SAMPLES: Cell<u8> = const { Cell::new(0) };
    }
    fn clock() -> Option<u64> {
        let n = SAMPLES.get();
        SAMPLES.set(n + 1);
        Some(if n == 0 { 11 } else { 1000 })
    }
    let bob = Fixture::new(HISTORY.peer, Some(2));
    let mut writer = bob.reopen();
    let view = Messages::new(&bob, Mode::Interactive, clock, 5);
    let mut reader = view
        .decrypt_reader(None, Cursor::new(&*FRAME))
        .unwrap()
        .value;
    assert_eq!(SAMPLES.get(), 1);
    SAMPLES.set(0);
    let input = OnRead {
        reader: FRAME.as_slice(),
        first: Some(|| {
            writer.import_revoke(&HISTORY.entries[8]).unwrap();
        }),
    };
    let mut output = Vec::new();
    let result = view.decrypt(None, input, |_| Ok(&mut output)).unwrap();
    assert_eq!(output, *BODY);
    assert_eq!(SAMPLES.get(), 1);
    assert_eq!(result.report.status, Sender::Valid);
    assert!(!result.report.stale);
    reader.seek(SeekFrom::Start(2)).unwrap();
    let mut bytes = Vec::new();
    reader.read_to_end(&mut bytes).unwrap();
    assert_eq!(bytes, BODY[2..]);
    assert_matches!(
        view.authenticate(None, Untouched),
        Err(Error::Policy(PolicyError::Stale))
    );
    let new = Messages::new(&writer, Mode::Interactive, clock, 5);
    assert_matches!(
        new.decrypt_reader(None, Cursor::new(&*FRAME)),
        Err(Error::Revoked(id)) if id == HISTORY.owner
    );
}

#[test]
fn indexed_reader_keeps_open_snapshot_across_refresh_policy_change_and_revocation() {
    thread_local! {
        static SAMPLES: std::cell::Cell<u8> = const { std::cell::Cell::new(0) };
    }
    fn clock() -> Option<u64> {
        SAMPLES.set(SAMPLES.get() + 1);
        Some(if SAMPLES.get() == 1 { 11 } else { 1000 })
    }

    let bob = Fixture::new(HISTORY.peer, Some(2));
    let mut writer = bob.reopen();
    let file = &FILES[1];
    let signature = OnRead {
        reader: Cursor::new(&file.indexed),
        first: Some(move || {
            // Commit a new observation during signature I/O, before signer resolution.
            writer
                .update(|p| {
                    let f = &mut p.contacts.get_mut(&HISTORY.owner).unwrap().freshness;
                    f.observed = Some(900);
                    f.local = Some(950);
                    Ok(())
                })
                .unwrap();
        }),
    };
    let view = Messages::new(&bob, Mode::Interactive, clock, 5);
    let opened = view
        .verified_reader(Signers::Known, Cursor::new(&file.body), signature)
        .unwrap();
    assert_eq!(opened.report.status, Sender::Valid);
    assert_eq!(opened.report.last_verified_sync_time, Some(10));
    assert!(!opened.report.stale);
    assert_eq!(SAMPLES.get(), 1);

    let (length, mut reader) = opened.value;
    let mut byte = [0];
    reader.read_exact(&mut byte).unwrap();
    assert_eq!(byte[0], file.body[0]);
    let mut refreshed = bob.reopen();
    let reopen = |store: &super::ClientStore<'_>, threshold| {
        Messages::new(store, Mode::Interactive, clock, threshold)
            .verified_reader(
                Signers::Known,
                Cursor::new(&file.body),
                Cursor::new(&file.indexed),
            )
            .map(|out| out.report)
    };
    let report = reopen(&refreshed, 5).unwrap();
    assert_eq!(report.last_verified_sync_time, Some(900));
    assert!(report.stale);
    assert!(!reopen(&refreshed, 100).unwrap().stale);

    refreshed.import_revoke(&HISTORY.entries[8]).unwrap();
    // Read the second leaf and reload the first after the revocation.
    for offset in [length - 1, 1] {
        reader.seek(SeekFrom::Start(offset)).unwrap();
        reader.read_exact(&mut byte).unwrap();
        assert_eq!(byte[0], file.body[offset as usize]);
    }
    assert_eq!(SAMPLES.get(), 3);
    assert_matches!(
        reopen(&refreshed, 100),
        Err(Error::Revoked(id)) if id == HISTORY.owner
    );
    assert_eq!(SAMPLES.get(), 4);
}
