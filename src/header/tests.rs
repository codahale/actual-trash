use std::io::Cursor;

use super::*;
use crate::{
    layout::MAX_MESSAGE,
    vectors::{ENCRYPTION, REJECT, Vector},
};

fn reference_header(v: &Vector) -> Vec<u8> {
    let mut bytes = v.bytes_at::<PREFIX>("header", 0).to_vec();
    let padded_recipient_count = u16::from_be_bytes(v.bytes_at("metadata", 16));
    for _ in 0..padded_recipient_count {
        bytes.extend_from_slice(&v.bytes_at::<RECIPIENT_ENTRY_SIZE>("header", bytes.len()));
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
        let padded_recipient_count = usize::from(u16::from_be_bytes(v.bytes_at("metadata", 16)));
        let fields = metadata(total, length, padded_recipient_count);
        assert_eq!(fields, v.bytes("metadata"));
        assert_eq!(digest(&keys.cm, &region, &fields, &root), v.bytes("d"));
        assert_eq!(
            manifest(&keys, &fields, &v.bytes("signature")),
            v.bytes_at("header", 64)
        );
        assert_eq!(Sha512::digest(frame.get_ref()), v.bytes("message_sha512"));

        let senders = [sender.public_key()];
        for i in v.recipient_indices() {
            let receiver = SecretKey::from_seed(&v.bytes(&format!("recipient_{i}"))).unwrap();
            let receivers = std::slice::from_ref(&receiver);
            let input = frame.get_ref().as_slice();
            let verified = crate::authenticate(receivers, &senders, input).unwrap();
            assert_eq!(verified.identities.sender, senders[0]);
            assert_eq!(verified.identities.recipient, receiver.public_key());
            assert_eq!(verified.payload_len, length);
            let mut output = Vec::new();
            let matched = crate::decrypt(receivers, &senders, input, &mut output).unwrap();
            assert_eq!(matched, verified.identities);
            assert_eq!(output, file);
            let (matched, mut reader) =
                crate::decrypt_reader(receivers, &senders, Cursor::new(input)).unwrap();
            assert_eq!(matched, verified.identities);
            output.clear();
            reader.read_to_end(&mut output).unwrap();
            assert_eq!(output, file);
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
    let total = frame.position() - base + 17;
    pending
        .finish(&mut frame, length, &root, |n| n + 17)
        .unwrap();
    assert_eq!(frame.position(), base + total);
    assert_eq!(&frame.get_ref()[..base as usize], b"prefix");
    let message = &frame.get_ref()[base as usize..];
    for receiver in &receivers {
        // Split a recipient entry across reads, as with a pipe.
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
            (
                opened.total,
                opened.body.plaintext_len(),
                opened.padded_recipient_count
            ),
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
fn every_recipient_opens_messages_across_batches_and_worker_counts() {
    let pool = |n| {
        rayon::ThreadPoolBuilder::new()
            .num_threads(n)
            .build()
            .unwrap()
    };
    let one = pool(1);
    let four = pool(4);
    // Exercise buffer reuse and a short final batch without needing a key
    // for every dummy recipient.
    let keys: Vec<_> = (0..33).map(|_| SecretKey::generate().unwrap()).collect();
    let public: Vec<_> = keys.iter().map(SecretKey::public_key).collect();
    for (writer, reader) in [(&one, &four), (&four, &one)] {
        let mut frame = Vec::new();
        writer.install(|| {
            crate::encrypt_with_padding(
                &keys[0],
                &public,
                2 * BATCH + 3,
                |n| n + 19,
                b"body".as_slice(),
                Cursor::new(&mut frame),
            )
            .unwrap();
        });
        frame.extend_from_slice(b"next");
        reader.install(|| {
            for key in &keys {
                let mut input = frame.as_slice();
                let mut out = Vec::new();
                let matched = crate::decrypt_frame(
                    std::slice::from_ref(key),
                    &public[..1],
                    &mut input,
                    frame.len() as u64 - 4,
                    &mut out,
                )
                .unwrap();
                assert_eq!(matched.recipient, key.public_key());
                assert_eq!(out, b"body");
                assert_eq!(input, b"next");
            }
        });
    }
}

#[test]
fn discovery_excludes_body_bytes_from_the_region_hash() {
    let sender = SecretKey::generate().unwrap();
    let keys = [
        SecretKey::generate().unwrap(),
        SecretKey::generate().unwrap(),
    ];
    let public = keys.each_ref().map(SecretKey::public_key);
    let senders = [sender.public_key()];
    let mut frame = Vec::new();
    crate::encrypt(
        &sender,
        &public,
        io::repeat(42).take((8 * RECIPIENT_ENTRY_SIZE) as u64),
        Cursor::new(&mut frame),
    )
    .unwrap();

    // Select the second key in wire order so the next read fills the buffer
    // with the last recipient entry and seven entries' worth of tree data.
    let first = read(&mut frame.as_slice(), &keys, &senders).unwrap();
    let second = if first.identities.recipient == public[0] {
        &keys[1..]
    } else {
        &keys[..1]
    };
    let mut input = frame.as_slice();
    let opened = read(&mut input, second, &senders).unwrap();
    let body = &frame[PREFIX + 2 * RECIPIENT_ENTRY_SIZE..];
    assert_eq!(opened.retained, &body[..7 * RECIPIENT_ENTRY_SIZE]);
    assert_eq!(input, &body[7 * RECIPIENT_ENTRY_SIZE..]);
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
    let body = PREFIX + 4 * RECIPIENT_ENTRY_SIZE;
    // Split after the first match, inside the next entry, or inside the root.
    // The unbroken read puts both matches in the same parallel search.
    for split in [
        PREFIX + 2 * RECIPIENT_ENTRY_SIZE,
        PREFIX + 2 * RECIPIENT_ENTRY_SIZE + 7,
        body + 17,
        bytes.len(),
    ] {
        let (first, rest) = bytes.split_at(split);
        let mut input = first.chain(rest);
        let opened = read(&mut input, &receivers, &senders).unwrap();
        assert_eq!(opened.identities.recipient, receivers[1].public_key());
        let mut tree = opened.retained;
        input.read_to_end(&mut tree).unwrap();
        assert!(tree == bytes[body..]);
    }

    // Without A's key B's partial entry must carry over to the next read.
    let (first, rest) = bytes.split_at(PREFIX + 2 * RECIPIENT_ENTRY_SIZE + 7);
    let opened = read(&mut first.chain(rest), &receivers[..1], &senders).unwrap();
    assert_eq!(opened.identities.recipient, receivers[0].public_key());

    // A pipe may pause immediately after the signed opening.
    struct Paused;
    impl Read for Paused {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            panic!("read past the opening")
        }
    }
    let mut input = bytes[..body + NODE_SIZE].chain(Paused);
    read(&mut input, &receivers, &senders).unwrap();

    // Both dummy entries and the retained root are part of the signed opening.
    for pos in [
        PREFIX,
        PREFIX + 3 * RECIPIENT_ENTRY_SIZE,
        PREFIX + 4 * RECIPIENT_ENTRY_SIZE,
    ] {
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
fn discovery_matches_the_last_entry_and_stops_at_the_limit() {
    let v = &ENCRYPTION[0];
    let sender = SecretKey::from_seed(&v.bytes("sender")).unwrap();
    let senders = [sender.public_key()];
    let receivers = [SecretKey::from_seed(&v.bytes("recipient_0")).unwrap()];
    let keys = MessageKeys::derive(&Hkdf::new(None, &v.bytes::<32>("z")), sender.as_ref());

    // Move the reference entry after 1023 dummy entries and sign the new region.
    let total = PREFIX + MAX_RECIPIENTS * RECIPIENT_ENTRY_SIZE;
    let mut frame = vec![0; total];
    frame[..64].copy_from_slice(&keys.cm);
    frame[total - RECIPIENT_ENTRY_SIZE..]
        .copy_from_slice(&v.bytes_at::<RECIPIENT_ENTRY_SIZE>("header", PREFIX));
    let fields = metadata(total as u64, 0, MAX_RECIPIENTS);
    let region = Sha512::digest(&frame[PREFIX..]);
    let d = digest(&keys.cm, &region, &fields, &tree::empty());
    let sig = sender.sign_digest(&d, CONTEXT).unwrap();
    frame[64..PREFIX].copy_from_slice(&manifest(&keys, &fields, &sig));
    let opened = crate::authenticate(&receivers, &senders, frame.as_slice()).unwrap();
    assert_eq!(opened.identities.recipient, receivers[0].public_key());

    // Put the only match one entry beyond the limit. Observe discovery before
    // the outer reader drains the rejected frame.
    frame.extend_from_within(total - RECIPIENT_ENTRY_SIZE..);
    frame[total - RECIPIENT_ENTRY_SIZE..total].fill(0);
    let mut input = frame.as_slice();
    let mut batches = Vec::new();
    assert!(matches!(
        read_inner(
            |buf, min| {
                if min == RECIPIENT_ENTRY_SIZE {
                    batches.push(buf.len() / RECIPIENT_ENTRY_SIZE);
                }
                read_at_least(&mut input, buf, min)
            },
            &receivers,
            &senders
        ),
        Err(Error::InvalidMessage)
    ));
    assert_eq!(batches[..4], [1, 8, 32, 128]);
    assert_eq!(input, &frame[total..]);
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
    frame.extend_from_slice(&[42; RECIPIENT_ENTRY_SIZE + 19]);
    for pos in [0, PREFIX - 1, header.len() - 1] {
        frame[pos] ^= 1;
        reject(&frame);
        frame[pos] ^= 1;
    }
    frame[64..PREFIX].copy_from_slice(&REJECT.bytes::<MANIFEST>("manifest"));
    reject(&frame);

    // Sign malformed layouts so that only the length and recipient count checks reject.
    let keys = MessageKeys::derive(&Hkdf::new(None, &v.bytes::<32>("z")), sender.as_ref());
    let region = v.bytes("recipient_digest");
    for (total, length, padded_recipient_count) in [
        (6756, 0, 1),
        (6757, 1, 1),
        (6757, 0, 2),
        (MAX_MESSAGE + 1, 0, 1),
        (6757, 0, 0),
        (MAX_MESSAGE, 0, MAX_RECIPIENTS + 1),
        (MAX_MESSAGE, crate::MAX_PAYLOAD_LEN + 1, 1),
    ] {
        let fields = metadata(total, length, padded_recipient_count);
        let d = digest(&keys.cm, &region, &fields, &tree::empty());
        let sig = sender.sign_digest(&d, CONTEXT).unwrap();
        frame[64..PREFIX].copy_from_slice(&manifest(&keys, &fields, &sig));
        reject(&frame);
    }
}

#[test]
fn signed_padded_recipient_count_must_include_the_selected_recipient() {
    let v = &ENCRYPTION[8]; // filler, A, B, filler
    let sender = SecretKey::from_seed(&v.bytes("sender")).unwrap();
    let receiver = SecretKey::from_seed(&v.bytes("recipient_2")).unwrap();
    let keys = MessageKeys::derive(&Hkdf::new(None, &v.bytes::<32>("z")), sender.as_ref());
    let mut frame = reference_header(v);
    let padded_recipient_count = 2;
    let total = PREFIX + padded_recipient_count * RECIPIENT_ENTRY_SIZE;
    let fields = metadata(total as u64, 0, padded_recipient_count);
    let region = Sha512::digest(&frame[PREFIX..total]);
    let d = digest(&keys.cm, &region, &fields, &tree::empty());
    let sig = sender.sign_digest(&d, CONTEXT).unwrap();
    frame[64..PREFIX].copy_from_slice(&manifest(&keys, &fields, &sig));

    let mut input = frame.as_slice();
    assert!(matches!(
        read(&mut input, &[receiver], &[sender.public_key()]),
        Err(Error::InvalidMessage)
    ));
    assert!(input.is_empty());
}

#[test]
fn a_recipient_cannot_reseal_changed_metadata_without_the_senders_signature() {
    let v = &ENCRYPTION[4]; // Three recipients and a nonempty tree.
    let sender = SecretKey::from_seed(&v.bytes("sender")).unwrap();
    let index = v.recipient_indices().next().unwrap();
    let receiver = SecretKey::from_seed(&v.bytes(&format!("recipient_{index}"))).unwrap();
    let keys = MessageKeys::derive(&Hkdf::new(None, &v.bytes::<32>("z")), sender.as_ref());
    let mut frame = Cursor::new(reference_header(v));
    frame.seek(SeekFrom::End(0)).unwrap();
    let (length, root) =
        tree::write(v.file().as_slice(), &mut frame, &Dem::new(&keys.stream)).unwrap();
    let mut frame = frame.into_inner();
    let total = u64::from_be_bytes(v.bytes_at("metadata", 0));
    let padded_recipient_count = usize::from(u16::from_be_bytes(v.bytes_at("metadata", 16)));
    let region = v.bytes::<64>("recipient_digest");
    let original_signature = v.bytes("signature");
    let senders = [sender.public_key()];

    for fields in [
        metadata(total + 1, length, padded_recipient_count),
        metadata(total, length - 1, padded_recipient_count),
    ] {
        // A co-recipient knows the manifest key and can make its GCM tag valid.
        frame[64..PREFIX].copy_from_slice(&manifest(&keys, &fields, &original_signature));
        let mut output = Vec::new();
        assert!(matches!(
            crate::decrypt(
                std::slice::from_ref(&receiver),
                &senders,
                frame.as_slice(),
                &mut output
            ),
            Err(Error::InvalidMessage)
        ));
        assert!(output.is_empty());

        // Re-signing the same fields makes the opening valid; the prior failure
        // therefore comes from the sender signature, not the metadata bounds.
        let d = digest(&keys.cm, &region, &fields, &root);
        let signature = sender.sign_digest(&d, CONTEXT).unwrap();
        frame[64..PREFIX].copy_from_slice(&manifest(&keys, &fields, &signature));
        let opened = read(
            &mut frame.as_slice(),
            std::slice::from_ref(&receiver),
            &senders,
        )
        .unwrap();
        assert_eq!(
            opened.total,
            u64::from_be_bytes(fields[..8].try_into().unwrap())
        );
        assert_eq!(
            opened.body.plaintext_len(),
            u64::from_be_bytes(fields[8..16].try_into().unwrap())
        );
    }
}

#[test]
fn signed_root_with_an_absent_child_hash_rejects_before_plaintext_release() {
    let v = &ENCRYPTION[2]; // One leaf; every right child on its path is absent.
    let sender = SecretKey::from_seed(&v.bytes("sender")).unwrap();
    let receiver = SecretKey::from_seed(&v.bytes("recipient_0")).unwrap();
    let keys = MessageKeys::derive(&Hkdf::new(None, &v.bytes::<32>("z")), sender.as_ref());
    let dem = Dem::new(&keys.stream);
    let mut frame = Cursor::new(reference_header(v));
    frame.seek(SeekFrom::End(0)).unwrap();
    let (length, original_root) = tree::write(v.file().as_slice(), &mut frame, &dem).unwrap();
    let mut frame = frame.into_inner();
    let start = PREFIX + RECIPIENT_ENTRY_SIZE;
    let mut node: [u8; NODE_SIZE] = frame[start..start + NODE_SIZE].try_into().unwrap();
    dem.node(0, &mut node);
    assert_eq!(&node[64..], &[0; 64]);
    node[64] = 1;
    dem.node(0, &mut node);
    frame[start..start + NODE_SIZE].copy_from_slice(&node);
    let root = tree::node_hash(&node);
    assert_ne!(root, original_root);

    // The malicious sender signs the modified root, so the opening succeeds.
    let fields = metadata(frame.len() as u64, length, 1);
    assert_eq!(fields, v.bytes("metadata"));
    let region = Sha512::digest(&frame[PREFIX..start]);
    let d = digest(&keys.cm, &region, &fields, &root);
    let signature = sender.sign_digest(&d, CONTEXT).unwrap();
    frame[64..PREFIX].copy_from_slice(&manifest(&keys, &fields, &signature));

    let receivers = std::slice::from_ref(&receiver);
    let senders = [sender.public_key()];
    assert!(matches!(
        crate::authenticate(receivers, &senders, frame.as_slice()),
        Err(Error::InvalidMessage)
    ));
    let mut output = Vec::new();
    assert!(matches!(
        crate::decrypt(receivers, &senders, frame.as_slice(), &mut output),
        Err(Error::InvalidMessage)
    ));
    assert!(output.is_empty());

    let (identities, mut reader) =
        crate::decrypt_reader(receivers, &senders, Cursor::new(frame)).unwrap();
    assert_eq!(identities.sender, senders[0]);
    assert_eq!(identities.recipient, receiver.public_key());
    assert_eq!(reader.payload_len(), length);
    assert_eq!(
        reader.read_to_end(&mut output).unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );
    assert!(output.is_empty());
}

#[test]
fn signed_internal_node_with_an_absent_child_hash_rejects_after_two_leaves() {
    use crate::{
        SEGMENT_SIZE,
        layout::{DEPTH, Node},
        vectors::contents,
    };

    let sender = SecretKey::generate().unwrap();
    let receiver = SecretKey::generate().unwrap();
    let mut frame = Cursor::new(Vec::new());
    let pending = write(&mut frame, &sender, &[receiver.public_key()], 1).unwrap();
    let base = frame.position() as usize;
    let dem = pending.dem();
    let prefix = 2 * SEGMENT_SIZE;
    let plain = contents(prefix + 1);
    let (length, original_root) = tree::write(plain.as_slice(), &mut frame, &dem).unwrap();

    // Replace the missing fourth leaf's hash and propagate the change to
    // the root. Check the original chain as we go.
    let missing = 3;
    let mut original = [0; 64];
    let mut replacement = [1; 64];
    for height in 1..=DEPTH {
        let node = Node::ancestor(missing, height);
        let start = base + node.offset() as usize;
        let bytes = frame.get_mut()[start..]
            .first_chunk_mut::<NODE_SIZE>()
            .unwrap();
        let old_hash = tree::node_hash(bytes);
        dem.node(node.index(), bytes);
        let child = if missing >= node.right() {
            &mut bytes[64..]
        } else {
            &mut bytes[..64]
        };
        assert_eq!(child, original);
        child.copy_from_slice(&replacement);
        dem.node(node.index(), bytes);
        original = old_hash;
        replacement = tree::node_hash(bytes);
    }
    assert_eq!(original, original_root);
    pending
        .finish(&mut frame, length, &replacement, |n| n)
        .unwrap();

    let receivers = &[receiver];
    let senders = &[sender.public_key()];
    let input = frame.get_ref().as_slice();
    assert!(matches!(
        crate::authenticate(receivers, senders, input),
        Err(Error::InvalidMessage)
    ));
    let mut output = Vec::new();
    assert!(matches!(
        crate::decrypt(receivers, senders, input, &mut output),
        Err(Error::InvalidMessage)
    ));
    assert!(output == plain[..prefix]);

    let (_, mut reader) = crate::decrypt_reader(receivers, senders, Cursor::new(input)).unwrap();
    let mut byte = [0];
    reader.seek(SeekFrom::Start(prefix as u64 - 1)).unwrap();
    reader.read_exact(&mut byte).unwrap();
    assert_eq!(byte[0], plain[prefix - 1]);
    assert_eq!(
        reader.read_exact(&mut byte).unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );
}

#[test]
fn invalid_recipients_do_not_write_a_header() {
    let sender = SecretKey::generate().unwrap();
    let keys = [sender.public_key(), sender.public_key()];
    for (recipients, padded_recipient_count) in [
        (&keys[..0], 1),
        (&keys[..1], 0),
        (&keys[..], 1),
        (&keys[..], 2),
        (&keys[..1], MAX_RECIPIENTS + 1),
    ] {
        let mut frame = Cursor::new(Vec::new());
        assert!(matches!(
            write(&mut frame, &sender, recipients, padded_recipient_count),
            Err(Error::InvalidRecipients)
        ));
        assert!(frame.get_ref().is_empty());
    }
}

#[test]
fn recipient_assignment_and_opening_use_both_keys() {
    let a = SecretKey::from_seed(&[1; 32]).unwrap();
    let b = SecretKey::from_seed(&[2; 32]).unwrap();
    let mixed = PublicKey::from_parts(a.as_ref().ek().clone(), b.as_ref().vk().clone());
    assert!(recipients::assign(&[a.public_key(), mixed.clone(), b.public_key()], 3).is_ok());

    let sender = SecretKey::generate().unwrap();
    let senders = &[sender.public_key()];
    let encrypt = |recipients: &[PublicKey]| {
        let mut frame = Cursor::new(Vec::new());
        crate::encrypt(&sender, recipients, io::empty(), &mut frame).unwrap();
        frame.into_inner()
    };
    let both = encrypt(&[a.public_key(), mixed.clone()]);
    let receiver = std::slice::from_ref(&a);
    let verified = crate::authenticate(receiver, senders, both.as_slice()).unwrap();
    assert_eq!(verified.identities.recipient, a.public_key());

    // Discovery stops at the first match. Check both shuffled entries separately.
    let cm = both.first_chunk().unwrap();
    let (entries, _) = both[PREFIX..].as_chunks::<RECIPIENT_ENTRY_SIZE>();
    let matches = entries
        .iter()
        .filter(|entry| {
            recipients::find(entry, cm, receiver, senders)
                .unwrap()
                .is_some()
        })
        .count();
    assert_eq!(matches, 1);

    let mixed_only = encrypt(&[mixed]);
    for key in [a, b] {
        assert!(matches!(
            crate::authenticate(&[key], senders, mixed_only.as_slice()),
            Err(Error::InvalidMessage)
        ));
    }
}
