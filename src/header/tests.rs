use std::io::Cursor;

use super::*;
use crate::{
    layout::MAX_MESSAGE,
    vectors::{ENCRYPTION, REJECT, Vector},
};

fn reference_header(v: &Vector) -> Vec<u8> {
    let mut bytes = v.bytes_at::<PREFIX>("header", 0).to_vec();
    let slots = u16::from_be_bytes(v.bytes_at("metadata", 16));
    for _ in 0..slots {
        bytes.extend_from_slice(&v.bytes_at::<SLOT>("header", bytes.len()));
    }
    bytes
}

#[test]
fn reference_messages() {
    for v in ENCRYPTION {
        let sender = SecretKey::from_seed(&v.bytes("sender")).unwrap();
        let keys = MessageKeys::derive(&Hkdf::new(None, &v.bytes::<32>("z")), sender.as_ref());
        assert_eq!(keys.cm, v.bytes("cm"));
        assert_eq!(*keys.stream, v.bytes("k"));
        assert_eq!(*keys.manifest, v.bytes("a"));
        let header = reference_header(&v);
        let region = Sha512::digest(&header[PREFIX..]);
        assert_eq!(region, v.bytes("recipient_digest"));

        let mut frame = Cursor::new(header);
        frame.seek(SeekFrom::End(0)).unwrap();
        let file = v.file();
        let dem = Dem::new(&keys.stream);
        let (length, root) = tree::write(file.as_slice(), &mut frame, &dem).unwrap();
        let padding = u64::from_be_bytes(v.bytes("padding_length"));
        tree::write_padding(&mut frame, &dem, padding).unwrap();
        let total = frame.position();
        let slots = usize::from(u16::from_be_bytes(v.bytes_at("metadata", 16)));
        let fields = metadata(total, length, slots);
        assert_eq!(fields, v.bytes("metadata"));
        assert_eq!(digest(&keys.cm, &region, &fields, &root), v.bytes("d"));
        assert_eq!(
            manifest(&keys, &fields, &v.bytes("signature")),
            v.bytes_at("header", 64)
        );
        assert_eq!(Sha512::digest(frame.get_ref()), v.bytes("message_sha512"));

        let receivers: Vec<_> = v
            .assigned_slots()
            .map(|i| SecretKey::from_seed(&v.bytes(&format!("recipient_{i}"))).unwrap())
            .collect();
        for receiver in &receivers {
            let mut input = frame.get_ref().as_slice();
            let opened = read(
                &mut input,
                std::slice::from_ref(receiver),
                &[sender.public_key()],
            )
            .unwrap();
            assert_eq!(opened.identities.sender, sender.public_key());
            assert_eq!(opened.identities.recipient, receiver.public_key());
            assert_eq!(
                (opened.total, opened.length, opened.slots),
                (total, length, slots)
            );
            assert_eq!(opened.root, root);
            let mut stream = opened.retained.as_slice().chain(input);
            let tree = tree::Tree {
                body: Body::new(length).unwrap(),
                dem: &opened.dem,
                root: opened.root,
            };
            let mut output = Vec::new();
            tree.verify(&mut stream, Some(&mut output)).unwrap();
            assert_eq!(output, file);
            tree::verify_padding(&mut stream, &opened.dem, padding).unwrap();
            assert_eq!(stream.read(&mut [0]).unwrap(), 0);
        }
    }
}

#[test]
fn random_assignment_and_streaming_round_trip() {
    let sender = SecretKey::generate().unwrap();
    let receivers = [
        SecretKey::generate().unwrap(),
        SecretKey::generate().unwrap(),
    ];
    let recipients = receivers.each_ref().map(SecretKey::public_key);
    let mut frame = Cursor::new(b"prefix".to_vec());
    let base = frame.seek(SeekFrom::End(0)).unwrap();
    let pending = write(&mut frame, &sender, &recipients, 5).unwrap();
    assert_eq!(frame.position(), base + header_len(5).unwrap());
    let dem = pending.dem();
    let (length, root) = tree::write(b"hello".as_slice(), &mut frame, &dem).unwrap();
    tree::write_padding(&mut frame, &dem, 17).unwrap();
    let total = frame.position() - base;
    pending.finish(&mut frame, total, length, &root).unwrap();
    assert_eq!(frame.position(), base + total);
    assert_eq!(&frame.get_ref()[..base as usize], b"prefix");
    let message = &frame.get_ref()[base as usize..];
    for receiver in &receivers {
        // Split a candidate slot across reads, as with a pipe.
        let (first, rest) = message.split_at(PREFIX + 17);
        let mut input = first.chain(rest);
        let opened = read(
            &mut input,
            std::slice::from_ref(receiver),
            &[recipients[0].clone(), sender.public_key()],
        )
        .unwrap();
        assert_eq!(opened.identities.recipient, receiver.public_key());
        assert_eq!(opened.identities.sender, sender.public_key());
        assert_eq!(
            (opened.total, opened.length, opened.slots),
            (total, length, 5)
        );
        let mut stream = opened.retained.as_slice().chain(input);
        let mut plain = Vec::new();
        tree::Tree {
            body: Body::new(length).unwrap(),
            dem: &opened.dem,
            root: opened.root,
        }
        .verify(&mut stream, Some(&mut plain))
        .unwrap();
        assert_eq!(plain, b"hello");
        tree::verify_padding(&mut stream, &opened.dem, 17).unwrap();
    }
}

#[test]
fn wire_order_precedes_identity_order() {
    let v = &ENCRYPTION[8]; // filler, A, B, filler
    let sender = SecretKey::from_seed(&v.bytes("sender")).unwrap();
    let a = SecretKey::from_seed(&v.bytes("recipient_1")).unwrap();
    let b = SecretKey::from_seed(&v.bytes("recipient_2")).unwrap();
    let receivers = [b, a];
    let mut frame = Cursor::new(reference_header(v));
    frame.seek(SeekFrom::End(0)).unwrap();
    tree::write(v.file().as_slice(), &mut frame, &Dem::new(&v.bytes("k"))).unwrap();
    let mut bytes = frame.into_inner();
    let senders = [sender.public_key(), sender.public_key()];
    let opened = read(&mut bytes.as_slice(), &receivers, &senders).unwrap();
    assert_eq!(opened.identities.recipient, receivers[1].public_key());

    // Both filler slots and the retained root are part of the signed opening.
    for pos in [PREFIX, PREFIX + 3 * SLOT, PREFIX + 4 * SLOT] {
        bytes[pos] ^= 1;
        let mut input = bytes.as_slice();
        assert!(matches!(
            read(&mut input, &receivers, &senders),
            Err(Error::InvalidMessage)
        ));
        assert!(input.is_empty());
        bytes[pos] ^= 1;
    }
}

#[test]
fn rejected_openings_consume_the_supplied_frame() {
    let v = &ENCRYPTION[0];
    let sender = SecretKey::from_seed(&v.bytes("sender")).unwrap();
    let receivers = [SecretKey::from_seed(&v.bytes("recipient_0")).unwrap()];
    let senders = [sender.public_key()];
    let header = reference_header(v);
    let reject = |bytes: &[u8]| {
        let mut input = bytes;
        assert!(matches!(
            read(&mut input, &receivers, &senders),
            Err(Error::InvalidMessage)
        ));
        assert!(input.is_empty());
    };
    for end in [0, 63, PREFIX - 1, PREFIX, header.len() - 1] {
        reject(&header[..end]);
    }
    let mut frame = header.clone();
    frame.extend_from_slice(&[42; SLOT + 19]);
    for pos in [0, PREFIX - 1, header.len() - 1] {
        frame[pos] ^= 1;
        reject(&frame);
        frame[pos] ^= 1;
    }
    frame[64..PREFIX].copy_from_slice(&REJECT.bytes::<MANIFEST>("manifest"));
    reject(&frame);

    // Sign malformed layouts so that only the length and slot checks reject.
    let keys = MessageKeys::derive(&Hkdf::new(None, &v.bytes::<32>("z")), sender.as_ref());
    let region = v.bytes("recipient_digest");
    for (total, length, slots) in [
        (6756, 0, 1),
        (MAX_MESSAGE + 1, 0, 1),
        (6757, 0, 0),
        (MAX_MESSAGE, 0, MAX_RECIPIENTS + 1),
        (MAX_MESSAGE, crate::MAX_PAYLOAD_LEN + 1, 1),
    ] {
        let fields = metadata(total, length, slots);
        let d = digest(&keys.cm, &region, &fields, &tree::empty());
        let sig = sender.sign_digest(&d, CONTEXT).unwrap();
        frame[64..PREFIX].copy_from_slice(&manifest(&keys, &fields, &sig));
        reject(&frame);
    }
}

#[test]
fn invalid_recipients_do_not_write_a_header() {
    let sender = SecretKey::generate().unwrap();
    let keys = [sender.public_key(), sender.public_key()];
    for (recipients, capacity) in [
        (&keys[..0], 1),
        (&keys[..1], 0),
        (&keys[..], 1),
        (&keys[..], 2),
        (&keys[..1], MAX_RECIPIENTS + 1),
    ] {
        let mut frame = Cursor::new(Vec::new());
        assert!(matches!(
            write(&mut frame, &sender, recipients, capacity),
            Err(Error::InvalidRecipients)
        ));
        assert!(frame.get_ref().is_empty());
    }
}
