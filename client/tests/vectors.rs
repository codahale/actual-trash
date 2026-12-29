#![forbid(unsafe_code)]

#[path = "../../keys/tests/support/mod.rs"]
pub mod key_events;
#[path = "support/offline.rs"]
pub mod offline;

use actual_trash_client::{Error, KeyUse, Messages, Mode, Outcome, Signers};
use actual_trash_keys::client::Sender;
use actual_trash_messages::Identity;
use key_events::client::{HISTORY, sync};
use offline::{BODY, FILES, FRAME, PEER, VECTOR, owner, receiver, signer};
use std::io::{Cursor, Read};

fn incoming<T>(result: Result<Outcome<T>, Error>, status: Sender) -> Option<T> {
    if status == Sender::Revoked {
        assert!(matches!(result, Err(Error::Revoked(id)) if id == HISTORY.owner));
        return None;
    }
    let out = result.unwrap();
    assert_eq!(out.report.signer, HISTORY.owner);
    assert_eq!(out.report.status, status);
    Some(out.value)
}

#[test]
fn offline_decisions_at_every_prefix() {
    let h = &*HISTORY;
    assert_eq!(Identity::from_bytes(VECTOR.bytes("sender")), h.owner);
    assert_eq!(Identity::from_bytes(VECTOR.bytes("receiver")), h.peer);
    assert_eq!(Identity::from(signer().verifying_key()), h.owner);
    let statuses = VECTOR.bytes::<11>("sender_status");
    let sign = VECTOR.bytes::<11>("can_sign");
    let encrypt = VECTOR.bytes::<11>("can_encrypt_peer");
    let mut alice = owner();
    let mut bob = receiver();
    for i in 0..11 {
        if i > 0 {
            sync(&mut alice, i - 1, 100, 503);
            sync(&mut bob, i - 1, 100, 509);
        }
        let status = [Sender::Unchecked, Sender::Valid, Sender::Revoked][usize::from(statuses[i])];
        let sender = Messages::new(&alice, [h.peer], [], Mode::Interactive, 110, 10);
        let recipient = Messages::new(
            &bob,
            [h.owner],
            [(h.peer, &*PEER)],
            Mode::Interactive,
            110,
            10,
        );
        let mut encrypted = Vec::new();
        let result = sender.encrypt(signer(), &[h.peer, h.peer], BODY.as_slice(), &mut encrypted);
        assert_eq!(result.is_ok(), encrypt[i] == 1, "encrypt at {i}");
        if encrypt[i] == 1 {
            let mut copy = Vec::new();
            let out = recipient.decrypt(encrypted.as_slice(), &mut copy).unwrap();
            assert_eq!(out.report.receiver, Some((h.peer, KeyUse::Active)));
            assert_eq!(copy, *BODY);
        } else {
            assert!(encrypted.is_empty());
        }

        let flat = sender.sign(signer(), BODY.as_slice());
        assert_eq!(flat.is_ok(), sign[i] == 1, "sign at {i}");
        let mut indexed = Vec::new();
        let signed = sender.sign_indexed(signer(), BODY.as_slice(), &mut indexed);
        assert_eq!(signed.is_ok(), sign[i] == 1);
        if let Ok(out) = flat {
            for sig in [out.value.as_slice(), &indexed] {
                let len = incoming(
                    recipient.verify(Signers::Known, BODY.as_slice(), sig),
                    status,
                );
                assert_eq!(len, Some(BODY.len() as u64));
            }
        } else {
            assert!(indexed.is_empty());
        }

        let mut copy = Vec::new();
        let plaintext = incoming(recipient.decrypt(FRAME.as_slice(), &mut copy), status);
        assert_eq!(
            copy,
            if plaintext.is_some() {
                BODY.as_slice()
            } else {
                &[]
            }
        );
        if let Some(n) = incoming(recipient.authenticate(FRAME.as_slice()), status) {
            assert_eq!(n, BODY.len() as u64);
        }
        if let Some(mut reader) = incoming(recipient.decrypt_reader(Cursor::new(&*FRAME)), status) {
            assert_eq!(reader.payload_len(), BODY.len() as u64);
            let mut copy = Vec::new();
            reader.read_to_end(&mut copy).unwrap();
            assert_eq!(copy, *BODY);
        }

        let empty = &FILES[0];
        for sig in [&empty.flat, &empty.indexed] {
            incoming(
                recipient.verify(Signers::Known, &[][..], sig.as_slice()),
                status,
            );
            incoming(
                recipient.verify(Signers::Only(h.owner), &[][..], sig.as_slice()),
                status,
            );
        }
    }
}

#[test]
fn multi_leaf_index_and_flat_signature() {
    let file = &FILES[1];
    let client = &offline::STATES[0];
    let messages = Messages::new(client, [], [], Mode::Interactive, 10, 5);
    let signer = Signers::Only(HISTORY.owner);
    for sig in [&file.indexed, &file.flat] {
        assert!(
            messages
                .verify(Signers::Known, file.body.as_slice(), sig.as_slice())
                .is_err()
        );
        let mut bytes = Vec::new();
        let verified = messages
            .verify_reader(signer, file.body.as_slice(), sig.as_slice(), &mut bytes)
            .unwrap();
        assert_eq!(bytes, file.body);
        assert_eq!(verified.value, bytes.len() as u64);
    }
    let mut bytes = Vec::new();
    let len = messages
        .verify_stream(
            signer,
            file.body.as_slice(),
            file.indexed.as_slice(),
            &mut bytes,
        )
        .unwrap()
        .value;
    assert_eq!(bytes, file.body);
    let mut range = Vec::new();
    let body = Cursor::new(&file.body);
    let signature = Cursor::new(&file.indexed);
    let verified = messages
        .verify_range(
            signer,
            body.clone(),
            signature.clone(),
            len - 2,
            Some(2),
            &mut range,
        )
        .unwrap();
    assert_eq!(verified.value, len);
    assert_eq!(range, bytes[bytes.len() - 2..]);
    let (size, mut reader) = messages
        .verified_reader(signer, body, signature)
        .unwrap()
        .value;
    assert_eq!(size, len);
    let mut full = Vec::new();
    reader.read_to_end(&mut full).unwrap();
    assert_eq!(full, bytes);
}
