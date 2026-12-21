use std::io::{self, BufRead, Cursor, Read, Seek, SeekFrom};

use actual_trash::{
    Error, Passphrase, PublicKey, SecretKey, authenticate, authenticate_frame, decrypt,
    decrypt_frame, decrypt_reader, encrypt, encrypt_with_padding, verify, verify_many,
};

#[path = "support/scheduled.rs"]
mod scheduled;
use scheduled::Scheduled;

#[test]
fn generated_key_round_trip() {
    let key = SecretKey::generate().unwrap();
    let pk = key.public_key();
    let encoded = pk.encode();
    assert_eq!(encoded.len(), 5547);
    assert_eq!(
        PublicKey::decode(format!("{encoded}\n").as_bytes()).unwrap(),
        pk
    );

    let passphrase = Passphrase::new("café").unwrap();
    let first = key.encrypt(&passphrase).unwrap();
    let second = key.encrypt(&passphrase).unwrap();
    assert_eq!(SecretKey::ENCRYPTED_LEN, 102);
    assert_eq!(first.len(), SecretKey::ENCRYPTED_LEN);
    assert_ne!(first, second);
    let equivalent = Passphrase::new("cafe\u{301}").unwrap();
    let restored = SecretKey::decrypt(format!("{first}\n").as_bytes(), &equivalent).unwrap();
    assert_eq!(restored.public_key(), pk);
    assert_eq!(restored.public_key().encode(), encoded);
    let file = b"some contents".as_slice();
    let sig = restored.sign(file).unwrap();
    assert_eq!(sig.len(), 4659);
    assert_ne!(sig, key.sign(file).unwrap());
    verify(&[pk], file, &sig).unwrap();
}

#[test]
fn signature_threshold_counts_distinct_keys_in_signature_order() {
    let alice = SecretKey::generate().unwrap();
    let bob = SecretKey::generate().unwrap();
    let signers = [bob.public_key(), alice.public_key(), alice.public_key()];
    let file = b"release".as_slice();
    let a = alice.sign(file).unwrap();
    let b = bob.sign(file).unwrap();
    let again = alice.sign(file).unwrap();
    let wrong = bob.sign(io::empty()).unwrap();
    let signatures = [&a, &wrong, &again, &b];
    let matched = verify_many(&signers, Scheduled::new(file, &[307]), &signatures, 2).unwrap();
    assert_eq!(matched, [&signers[1], &signers[0]]);
    assert!(std::ptr::eq(matched[0], &signers[1]));
    for (sigs, threshold) in [
        (&signatures[..], 0),
        (&signatures[..], 3),
        (&signatures[..3], 2),
        (&[&a, &a][..], 2),
        (&[][..], 1),
    ] {
        assert!(matches!(
            verify_many(&signers, file, sigs, threshold),
            Err(Error::InvalidSignature)
        ));
    }
    assert!(matches!(
        verify_many(&[], file, &signatures, 1),
        Err(Error::InvalidKey)
    ));
}

#[test]
fn verification_stops_only_when_the_result_is_decided() {
    struct Signature<'a>(Option<&'a [u8; actual_trash::FLAT_SIGNATURE_SIZE]>);

    impl std::borrow::Borrow<[u8; actual_trash::FLAT_SIGNATURE_SIZE]> for Signature<'_> {
        fn borrow(&self) -> &[u8; actual_trash::FLAT_SIGNATURE_SIZE] {
            self.0.expect("unnecessary signature check")
        }
    }

    let alice = SecretKey::generate().unwrap();
    let bob = SecretKey::generate().unwrap();
    let signers = [alice.public_key(), bob.public_key()];
    let a = alice.sign(io::empty()).unwrap();
    let b = bob.sign(io::empty()).unwrap();
    let signatures = [Signature(Some(&b)), Signature(Some(&a)), Signature(None)];
    assert_eq!(
        verify_many(&signers, io::empty(), &signatures, 1).unwrap(),
        [&signers[1], &signers[0]]
    );

    let wrong = alice.sign(b"other".as_slice()).unwrap();
    let signatures = [Signature(Some(&wrong)), Signature(None)];
    assert!(matches!(
        verify_many(&signers, io::empty(), &signatures, 2),
        Err(Error::InvalidSignature)
    ));
}

#[test]
fn multiple_recipients_and_batches() {
    let sender = SecretKey::generate().unwrap();
    let receivers = [
        SecretKey::generate().unwrap(),
        SecretKey::generate().unwrap(),
    ];
    let recipients = [receivers[0].public_key(), receivers[1].public_key()];
    let senders = [recipients[1].clone(), sender.public_key()];
    let body: Vec<_> = (0..=250u8).cycle().take((9 << 20) + 17).collect();
    let mut msg = Vec::new();
    encrypt(
        &sender,
        &recipients,
        Scheduled::new(&body[..], &[307]),
        Cursor::new(&mut msg),
    )
    .unwrap();
    assert_eq!(msg.len(), 4725 + 2032 * 2 + 35 * 128 + body.len());
    for (i, receiver) in receivers.iter().enumerate() {
        let mut output = Vec::new();
        let matched = decrypt(
            std::slice::from_ref(receiver),
            &senders,
            Cursor::new(&msg),
            &mut output,
        )
        .unwrap();
        assert_eq!(matched.sender, senders[1]);
        assert_eq!(matched.recipient, recipients[i]);
        assert_eq!(output, body);
    }
    let mut output = Vec::new();
    decrypt(&receivers, &senders, Cursor::new(msg), &mut output).unwrap();
    assert_eq!(output, body);
}

#[test]
fn every_recipient_can_decrypt() {
    let sender = SecretKey::from_seed(&[0; 32]).unwrap();
    let senders = [sender.public_key()];
    let receivers: Vec<_> = (1..=33)
        .map(|i| SecretKey::from_seed(&[i; 32]).unwrap())
        .collect();
    let recipients: Vec<_> = receivers
        .iter()
        .map(|key| PublicKey::decode(key.public_key().encode().as_bytes()).unwrap())
        .collect();
    let body = b"shared message";
    for n in [15, 16, 17, 33] {
        let mut msg = Vec::new();
        encrypt(&sender, &recipients[..n], &body[..], Cursor::new(&mut msg)).unwrap();
        assert_eq!(msg.len(), 4725 + 2032 * n + 28 * 128 + body.len());
        for (i, receiver) in receivers[..n].iter().enumerate() {
            let mut out = Vec::new();
            let matched = decrypt(
                std::slice::from_ref(receiver),
                &senders,
                Cursor::new(&msg),
                &mut out,
            )
            .unwrap();
            assert_eq!(matched.sender, senders[0]);
            assert_eq!(matched.recipient, recipients[i]);
            assert_eq!(out, body);
        }
    }
}

#[test]
fn reject_invalid_recipient_lists_before_output() {
    let key = SecretKey::generate().unwrap();
    let pk = key.public_key();
    for list in [vec![], vec![pk.clone(), pk.clone()], vec![pk; 1025]] {
        let mut output = Vec::new();
        assert!(matches!(
            encrypt(&key, &list, io::empty(), Cursor::new(&mut output)),
            Err(Error::InvalidRecipients)
        ));
        assert!(output.is_empty());
    }
}

struct Counted(Cursor<Vec<u8>>, usize);

impl Read for Counted {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.0.read(buf)?;
        self.1 += n;
        Ok(n)
    }
}

impl Seek for Counted {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        self.0.seek(pos)
    }
}

#[test]
fn authentication_reads_the_message_once_and_stops_at_eof() {
    let sender = SecretKey::generate().unwrap();
    let keys = [SecretKey::generate().unwrap()];
    let senders = [sender.public_key()];
    let mut msg = Cursor::new(b"prefix".to_vec());
    msg.set_position(6);
    encrypt(&sender, &[keys[0].public_key()], &b"data"[..], &mut msg).unwrap();
    let end = msg.get_ref().len();
    let mut input = Counted(msg, 0);
    input.0.set_position(6);
    let result: actual_trash::Authentication = authenticate(&keys, &senders, &mut input).unwrap();
    assert_eq!(result.identities.sender, senders[0]);
    assert_eq!(result.identities.recipient, keys[0].public_key());
    assert_eq!(result.payload_len, 4);
    assert_eq!(input.1, end - 6);
    assert_eq!(input.0.position(), end as u64);
}

#[test]
fn into_inner_preserves_the_ciphertext_position() {
    let keys = [SecretKey::generate().unwrap()];
    let public = [keys[0].public_key()];
    let mut msg = Vec::new();
    encrypt(
        &keys[0],
        &public,
        io::repeat(0).take((1 << 20) + 1),
        Cursor::new(&mut msg),
    )
    .unwrap();
    let (_, reader) = decrypt_reader(&keys, &public, Cursor::new(msg)).unwrap();
    let mut input = reader.into_inner();
    assert_eq!(input.position(), input.get_ref().len() as u64);
    input.rewind().unwrap();
    let (_, mut reader) = decrypt_reader(&keys, &public, input).unwrap();
    reader.read_exact(&mut [0]).unwrap();
    reader.seek(SeekFrom::End(0)).unwrap();
    assert_eq!(reader.into_inner().position(), 6757 + 28 * 128 + (1 << 20));
}

#[test]
fn buffered_plaintext_reads_share_the_seek_position() {
    let keys = [SecretKey::generate().unwrap()];
    let public = [keys[0].public_key()];
    let mut body = vec![b'x'; (1 << 20) - 3];
    let start = body.len() as u64;
    body.extend_from_slice(b"first\nlast");
    let mut msg = Vec::new();
    encrypt(&keys[0], &public, body.as_slice(), Cursor::new(&mut msg)).unwrap();
    let (_, mut reader) = decrypt_reader(&keys, &public, Cursor::new(msg)).unwrap();
    reader.seek(SeekFrom::Start(start)).unwrap();
    assert_eq!(reader.fill_buf().unwrap(), b"fir");
    reader.consume(1);
    assert_eq!(reader.fill_buf().unwrap(), b"ir");
    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    assert_eq!(line, "irst\n");
    assert_eq!(reader.stream_position().unwrap(), start + 6);
    assert_eq!(reader.fill_buf().unwrap(), b"last");
    reader.consume(4);
    assert!(reader.fill_buf().unwrap().is_empty());
    reader.seek(SeekFrom::Start(start)).unwrap();
    assert_eq!(reader.fill_buf().unwrap(), b"fir");
}

#[test]
fn reader_seeks_in_plaintext_and_only_rereads_requested_segments() {
    let keys = [SecretKey::generate().unwrap()];
    let public = [keys[0].public_key()];
    let segment = 1 << 20;
    let body: Vec<_> = (0..=250u8).cycle().take(2 * segment + 23).collect();
    let mut msg = Cursor::new(b"prefix".to_vec());
    msg.set_position(6);
    encrypt(&keys[0], &public, body.as_slice(), &mut msg).unwrap();
    let mut input = Counted(msg, 0);
    input.0.set_position(6);
    let (matched, mut reader) = decrypt_reader(&keys, &public, &mut input).unwrap();
    assert_eq!(matched.sender, public[0]);
    assert_eq!(matched.recipient, public[0]);
    assert_eq!(reader.payload_len(), body.len() as u64);
    assert_eq!(reader.stream_position().unwrap(), 0);
    assert!(reader.seek(SeekFrom::Current(-1)).is_err());
    assert_eq!(reader.read(&mut []).unwrap(), 0);
    let start = 2 * segment - 3;
    reader.seek(SeekFrom::Start(start as u64)).unwrap();
    let mut buf = [0; 9];
    reader.read_exact(&mut buf).unwrap();
    assert_eq!(buf, body[start..start + buf.len()]);
    reader.seek(SeekFrom::End(-9)).unwrap();
    reader.read_exact(&mut buf).unwrap();
    assert_eq!(buf, body[body.len() - 9..]);
    assert_eq!(reader.read(&mut buf).unwrap(), 0);
    assert!(reader.seek(SeekFrom::Start(u64::MAX)).is_err());
    assert_eq!(reader.payload_len(), body.len() as u64);
    assert!(reader.seek(SeekFrom::Current(1)).is_err());
    assert_eq!(reader.read(&mut buf).unwrap(), 0);
    drop(reader);
    // Signed opening plus exactly two authenticated paths, including the cached tail.
    assert_eq!(input.1, 6757 + 128 + 2 * 28 * 128 + segment + 23);

    let mut msg = Vec::new();
    encrypt(&keys[0], &public, io::empty(), Cursor::new(&mut msg)).unwrap();
    let (_, mut empty) = decrypt_reader(&keys, &public, Cursor::new(msg)).unwrap();
    assert_eq!(empty.payload_len(), 0);
    assert_eq!(empty.read(&mut buf).unwrap(), 0);
}

#[test]
fn authentication_failures_are_opaque_and_release_nothing() {
    let sender = SecretKey::generate().unwrap();
    let receivers = [SecretKey::generate().unwrap()];
    let senders = [sender.public_key()];
    let recipients = [receivers[0].public_key(), sender.public_key()];
    let mut msg = Vec::new();
    encrypt(
        &sender,
        &recipients,
        b"payload".as_slice(),
        Cursor::new(&mut msg),
    )
    .unwrap();
    let reject = |keys: &[SecretKey], acceptable: &[PublicKey], data: &[u8]| {
        assert!(matches!(
            decrypt_reader(keys, acceptable, Cursor::new(data)),
            Err(Error::InvalidMessage)
        ));
        assert!(matches!(
            authenticate(keys, acceptable, Cursor::new(data)),
            Err(Error::InvalidMessage)
        ));
        let mut output = Vec::new();
        assert!(matches!(
            decrypt(keys, acceptable, Cursor::new(data), &mut output),
            Err(Error::InvalidMessage)
        ));
        assert!(output.is_empty());
    };
    reject(&[], &senders, &msg);
    reject(&receivers, &[], &msg);
    reject(&receivers, &recipients[..1], &msg);
    reject(&[SecretKey::generate().unwrap()], &senders, &msg);
    let body = 4725 + 2 * 2032;
    for n in [
        0,
        1,
        63,
        64,
        4724,
        body - 1,
        body,
        body + 128,
        msg.len() - 1,
    ] {
        reject(&receivers, &senders, &msg[..n]);
    }
    for i in [
        0,
        64,
        4709,
        4725,
        4725 + 1920,
        4725 + 1984,
        4725 + 2016,
        4725 + 2032,
        body - 1,
        body,
        body + 127,
    ] {
        msg[i] ^= 1;
        reject(&receivers, &senders, &msg);
        msg[i] ^= 1;
    }
    msg[4725..body].rotate_left(2032);
    reject(&receivers, &senders, &msg);
}

#[test]
fn verified_prefix_and_independent_range_reads() {
    let keys = [SecretKey::generate().unwrap()];
    let public = [keys[0].public_key()];
    let first = vec![7; 1 << 20];
    let mut msg = Vec::new();
    encrypt(
        &keys[0],
        &public,
        first.as_slice().chain(&[8][..]),
        Cursor::new(&mut msg),
    )
    .unwrap();
    *msg.last_mut().unwrap() ^= 1;
    let mut output = Vec::new();
    assert!(matches!(
        decrypt(&keys, &public, msg.as_slice(), &mut output),
        Err(Error::InvalidMessage)
    ));
    assert_eq!(output, first);
    assert!(matches!(
        authenticate(&keys, &public, msg.as_slice()),
        Err(Error::InvalidMessage)
    ));
    let (_, mut reader) = decrypt_reader(&keys, &public, Cursor::new(&msg)).unwrap();
    assert_eq!(reader.fill_buf().unwrap(), first);
    reader.seek(SeekFrom::End(-1)).unwrap();
    assert_eq!(
        reader.fill_buf().unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );
    reader.rewind().unwrap();
    assert_eq!(reader.fill_buf().unwrap(), first);
}

#[test]
fn arbitrary_padding_and_exact_frame_boundaries() {
    let keys = [SecretKey::generate().unwrap()];
    let public = [keys[0].public_key()];
    for plain in [b"".as_slice(), b"data"] {
        let mut msg = Vec::new();
        let padding = (1 << 20) + 3;
        let minimum = 4725 + 4 * 2032 + if plain.is_empty() { 0 } else { 28 * 128 + 4 };
        encrypt_with_padding(
            &keys[0],
            &public,
            4,
            |n| {
                assert_eq!(n, minimum);
                n + padding
            },
            plain,
            Cursor::new(&mut msg),
        )
        .unwrap();
        assert_eq!(msg.len() as u64, minimum + padding);
        let mut output = Vec::new();
        decrypt(&keys, &public, msg.as_slice(), &mut output).unwrap();
        assert_eq!(output, plain);
        let end = msg.len() - 1;
        msg[end] ^= 1;
        assert!(matches!(
            authenticate(&keys, &public, msg.as_slice()),
            Err(Error::InvalidMessage)
        ));
        let (_, mut reader) = decrypt_reader(&keys, &public, Cursor::new(&msg)).unwrap();
        assert_eq!(reader.fill_buf().unwrap(), plain);
        msg[end] ^= 1;
        msg.push(0);
        for frame in [msg.as_slice(), &msg[..end]] {
            assert!(matches!(
                authenticate(&keys, &public, frame),
                Err(Error::InvalidMessage)
            ));
            assert!(matches!(
                decrypt_reader(&keys, &public, Cursor::new(frame)),
                Err(Error::InvalidMessage)
            ));
            let mut out = Vec::new();
            assert!(matches!(
                decrypt(&keys, &public, frame, &mut out),
                Err(Error::InvalidMessage)
            ));
            assert_eq!(out, plain);
        }
        let mut bounded = msg.as_slice();
        authenticate_frame(&keys, &public, &mut bounded, minimum + padding).unwrap();
        assert_eq!(bounded, &[0]);
    }
    for total in [6756, actual_trash::MAX_MESSAGE_LEN + 1] {
        assert!(matches!(
            encrypt_with_padding(
                &keys[0],
                &public,
                1,
                |_| total,
                io::empty(),
                Cursor::new(Vec::new())
            ),
            Err(Error::InvalidLength)
        ));
    }
}

#[test]
fn external_length_is_exact_even_at_transport_eof() {
    let keys = [SecretKey::generate().unwrap()];
    let public = [keys[0].public_key()];
    let mut frame = Cursor::new(Vec::new());
    encrypt(&keys[0], &public, b"hello".as_slice(), &mut frame).unwrap();
    let len = frame.position();
    let mut bytes = frame.into_inner();
    for declared in [len - 1, len + 1] {
        let mut out = Vec::new();
        assert!(matches!(
            decrypt_frame(&keys, &public, bytes.as_slice(), declared, &mut out),
            Err(Error::InvalidMessage)
        ));
        assert!(out.is_empty());
        assert!(matches!(
            authenticate_frame(&keys, &public, bytes.as_slice(), declared),
            Err(Error::InvalidMessage)
        ));
    }
    bytes.extend_from_slice(b"next");
    let mut input = bytes.as_slice();
    let mut out = Vec::new();
    decrypt_frame(&keys, &public, &mut input, len, &mut out).unwrap();
    assert_eq!(out, b"hello");
    assert_eq!(input, b"next");

    // Rejection before signature verification drains only this frame.
    bytes[64] ^= 1;
    let mut input = bytes.as_slice();
    assert!(matches!(
        authenticate_frame(&keys, &public, &mut input, len),
        Err(Error::InvalidMessage)
    ));
    assert_eq!(input, b"next");
}

#[test]
fn reader_errors_are_distinct_from_a_truncated_message() {
    struct Fault;
    impl Read for Fault {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            Err(io::ErrorKind::UnexpectedEof.into())
        }
    }
    let keys = [SecretKey::generate().unwrap()];
    let public = [keys[0].public_key()];
    let mut frame = Cursor::new(Vec::new());
    encrypt(&keys[0], &public, b"hello".as_slice(), &mut frame).unwrap();
    let bytes = frame.get_ref();
    for n in [0, 65, 4726, 6758, bytes.len() - 1] {
        let prefix = &bytes[..n];
        assert!(matches!(
            authenticate(&keys, &public, prefix.chain(Fault)),
            Err(Error::Io(e)) if e.kind() == io::ErrorKind::UnexpectedEof
        ));
        assert!(matches!(
            authenticate(&keys, &public, prefix),
            Err(Error::InvalidMessage)
        ));
    }
}

#[test]
fn maximum_recipient_count_and_empty_body() {
    assert_eq!(actual_trash::MAX_RECIPIENTS, 1024);
    assert_eq!(actual_trash::MAX_PAYLOAD_LEN, 1 << 48);
    let key = SecretKey::generate().unwrap();
    let mut recipients = vec![key.public_key()];
    for _ in 1..actual_trash::MAX_RECIPIENTS {
        recipients.push(SecretKey::generate().unwrap().public_key());
    }
    let mut msg = Vec::new();
    encrypt(&key, &recipients, io::empty(), Cursor::new(&mut msg)).unwrap();
    assert_eq!(msg.len(), 2_085_493);
    let mut output = Vec::new();
    let matched = decrypt(&[key], &recipients[..1], Cursor::new(msg), &mut output).unwrap();
    assert_eq!(matched.sender, recipients[0]);
    assert_eq!(matched.recipient, recipients[0]);
    assert!(output.is_empty());
}
