use std::io::{self, BufRead, Cursor, Read, Seek, SeekFrom};

use actual_trash::{
    Error, Identity, Padding, PaddingPolicy, PublicKeySet, SecretKey, authenticate, decrypt,
    decrypt_reader, encrypt, index_signature, strip_index, verify, verify_reader, verify_stream,
};

mod support;
use support::{
    fail_read_after::FailReadAfter,
    fault::{Fail, Fault},
    fixtures::{keys, payload, pools},
    keys::{EXP, NOW, first_recipient, seeded_key},
    layout::{
        CHUNK, CHUNK_HEADER, COMMITMENT, ENTRY, FLAT, PREFIX, SEGMENT, SUBTREE_CERT, TRAILER,
        body_end, header_len, message_len,
    },
    messages::{check_damaged_message, message_fixtures},
    scheduled::Scheduled,
};

#[test]
fn generated_key_round_trip() {
    let key = SecretKey::generate(NOW, EXP).unwrap();
    let pks = key.public_key_set().unwrap();
    let encoded = pks.encode();
    // 1 + 64 + 1 + 1584 + 29792 = 31442 raw bytes -> 41923 base64url chars.
    assert_eq!(encoded.len(), 41_923);
    assert_eq!(
        PublicKeySet::decode(format!("{encoded}\n").as_bytes()).unwrap(),
        pks
    );

    let hex = key.identity().to_hex();
    assert_eq!(hex.len(), 128);
    assert_eq!(Identity::from_hex(&hex).unwrap(), key.identity());
    assert_eq!(key.identity().to_string(), hex);

    let file = b"some contents".as_slice();
    let sig = key.sign(file).unwrap();
    assert_eq!(sig.len(), FLAT);
    assert_ne!(sig, key.sign(file).unwrap());
    verify(&[pks], file, sig.as_slice()).unwrap();
    verify(&[key.identity()], file, sig.as_slice()).unwrap();
}

#[cfg(feature = "keyring")]
#[test]
fn keyring_end_to_end_round_trip() {
    use actual_trash::keyring::{
        Argon2Params, IdentityRef, KeyringDir, Nickname, Passphrase, PublicKeyring, SecretKeyring,
    };

    let tmp = tempfile::tempdir().unwrap();
    let dir = KeyringDir::new(tmp.path()).unwrap();
    let params = Argon2Params::new(32_768, 2, 1).unwrap();
    let key = SecretKey::generate(NOW, EXP).unwrap();

    {
        let (mut secret, created) =
            SecretKeyring::open_or_create(&dir, Passphrase::new("café").unwrap(), Some(params))
                .unwrap();
        assert!(created);
        secret
            .insert_secret_key(&key, NOW, true, &[Nickname::new("alice").unwrap()])
            .unwrap();
        secret.save().unwrap();
    }
    let mut public = PublicKeyring::open_or_create(&dir).unwrap();
    public.upsert_local_key(&key, NOW).unwrap();

    // Raw UTF-8: NFD does not match NFC.
    assert!(SecretKeyring::open_read_only(&dir, Passphrase::new("cafe\u{301}").unwrap()).is_err());

    assert_eq!(SecretKeyring::encrypted_params(&dir).unwrap(), params);
    let secret = SecretKeyring::open_read_only(&dir, Passphrase::new("café").unwrap()).unwrap();
    let alice_ref = IdentityRef::parse("alice").unwrap();
    let alice_id = secret.resolve_identity_ref(&alice_ref).unwrap();
    assert_eq!(alice_id, key.identity());
    let restored = secret.load_secret_key(alice_id).unwrap();
    assert_eq!(restored.kem_key_count(), 1);

    let recipients = public.active_recipients(alice_id, NOW).unwrap();
    let mut message = Vec::new();
    encrypt(
        &restored,
        &recipients,
        Padding::none(),
        b"keyring payload".as_slice(),
        &mut message,
    )
    .unwrap();
    let mut plain = Vec::new();
    let matched = decrypt(&[restored], &[alice_id], message.as_slice(), &mut plain).unwrap();
    assert_eq!(matched.sender, alice_id);
    assert_eq!(plain, b"keyring payload");
}

#[test]
fn multi_kem_rotation_and_signing_only_keys() {
    let sender = SecretKey::generate_signing_only().unwrap();
    let mut bob = SecretKey::generate(NOW, NOW + 100).unwrap();
    let k1 = bob.active_recipients(NOW).unwrap().pop().unwrap();
    let k2 = bob.add_kem_key(NOW + 50, NOW + 200).unwrap().recipient();
    let bob_pub = bob.public_key_set().unwrap();
    assert_eq!(bob_pub.kem_keys().len(), 2);
    assert_eq!(bob_pub.active_recipients(NOW).len(), 1);
    assert_eq!(bob_pub.active_recipients(NOW + 75).len(), 2);
    assert_eq!(bob_pub.active_recipients(NOW + 150).len(), 1);
    assert!(bob_pub.active_recipients(NOW + 200).is_empty());

    // Encrypting to both active KEM keys of Bob succeeds and Bob can decrypt.
    let recipients = bob_pub.active_recipients(NOW + 75);
    assert_eq!(recipients.len(), 2);
    let mut msg = Vec::new();
    encrypt(
        &sender,
        &recipients,
        Padding::none(),
        b"rotated".as_slice(),
        &mut msg,
    )
    .unwrap();
    let mut out = Vec::new();
    let matched = decrypt(&[bob], &[sender.identity()], msg.as_slice(), &mut out).unwrap();
    assert_eq!(matched.sender, sender.identity());
    assert!(matched.recipient == k1 || matched.recipient == k2);
    assert_eq!(out, b"rotated");

    // Signing-only keys can sign & verify, and cannot decrypt.
    let sig = sender.sign(b"signed-only".as_slice()).unwrap();
    let sender_pub = sender.public_key_set().unwrap();
    assert!(sender_pub.kem_keys().is_empty());
    verify(&[sender_pub], b"signed-only".as_slice(), sig.as_slice()).unwrap();
    assert!(matches!(
        authenticate(&[sender], &[bob_pub.identity()], msg.as_slice()),
        Err(Error::InvalidMessage)
    ));
}

#[test]
fn multiple_recipients_and_chunks() {
    let sender = SecretKey::generate(NOW, EXP).unwrap();
    let receivers = [
        SecretKey::generate(NOW, EXP).unwrap(),
        SecretKey::generate(NOW, EXP).unwrap(),
    ];
    let recipients = [
        first_recipient(&receivers[0]),
        first_recipient(&receivers[1]),
    ];
    let senders = [receivers[1].identity(), sender.identity()];
    let body: Vec<_> = (0..=250u8).cycle().take(2 * CHUNK + 17).collect();
    let mut msg = Vec::new();
    encrypt(
        &sender,
        &recipients,
        Padding::none(),
        Scheduled::new(&body[..], &[307]),
        &mut msg,
    )
    .unwrap();
    assert_eq!(msg.len(), message_len(2, body.len()));
    for (i, receiver) in receivers.iter().enumerate() {
        let mut output = Vec::new();
        let matched = decrypt(
            std::slice::from_ref(receiver),
            &senders,
            msg.as_slice(),
            &mut output,
        )
        .unwrap();
        assert_eq!(matched.sender, senders[1]);
        assert_eq!(matched.recipient, recipients[i]);
        assert_eq!(output, body);
    }
    let mut output = Vec::new();
    decrypt(&receivers, &senders, msg.as_slice(), &mut output).unwrap();
    assert_eq!(output, body);
}

#[test]
fn every_recipient_can_decrypt() {
    let sender = seeded_key(0);
    let senders = [sender.identity()];
    let receivers: Vec<_> = (1..=33).map(seeded_key).collect();
    let recipients: Vec<_> = receivers
        .iter()
        .enumerate()
        .map(|(i, key)| {
            if i < 2 {
                let decoded =
                    PublicKeySet::decode(key.public_key_set().unwrap().encode().as_bytes())
                        .unwrap();
                decoded.active_recipients(NOW).pop().unwrap()
            } else {
                first_recipient(key)
            }
        })
        .collect();
    let body = b"shared message";
    for n in [15, 16, 17, 33] {
        let mut msg = Vec::new();
        encrypt(
            &sender,
            &recipients[..n],
            Padding::none(),
            &body[..],
            &mut msg,
        )
        .unwrap();
        assert_eq!(msg.len(), message_len(n, body.len()));
        for (i, receiver) in receivers[..n].iter().enumerate() {
            let mut out = Vec::new();
            let matched = decrypt(
                std::slice::from_ref(receiver),
                &senders,
                msg.as_slice(),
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
    let key = SecretKey::generate(NOW, EXP).unwrap();
    let target = first_recipient(&key);
    for list in [
        vec![],
        vec![target.clone(), target.clone()],
        vec![target; actual_trash::MAX_RECIPIENTS + 1],
    ] {
        let mut output = Vec::new();
        assert!(matches!(
            encrypt(&key, &list, Padding::none(), io::empty(), &mut output),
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
    let sender = SecretKey::generate(NOW, EXP).unwrap();
    let keys = [SecretKey::generate(NOW, EXP).unwrap()];
    let senders = [sender.identity()];
    let recipient = first_recipient(&keys[0]);
    let mut msg = b"prefix".to_vec();
    encrypt(
        &sender,
        std::slice::from_ref(&recipient),
        Padding::none(),
        &b"data"[..],
        &mut msg,
    )
    .unwrap();
    let end = msg.len();
    let mut input = Counted(Cursor::new(msg), 0);
    input.0.set_position(6);
    let result: actual_trash::Authentication = authenticate(&keys, &senders, &mut input).unwrap();
    assert_eq!(result.identities.sender, senders[0]);
    assert_eq!(result.identities.recipient, recipient);
    assert_eq!(result.payload_len, 4);
    assert_eq!(input.1, end - 6);
    assert_eq!(input.0.position(), end as u64);
}

#[test]
fn into_inner_preserves_the_ciphertext_position() {
    let keys = [SecretKey::generate(NOW, EXP).unwrap()];
    let recipients = [first_recipient(&keys[0])];
    let senders = [keys[0].identity()];
    let mut msg = Vec::new();
    encrypt(
        &keys[0],
        &recipients,
        Padding::none(),
        io::repeat(0).take(CHUNK as u64 + 1),
        &mut msg,
    )
    .unwrap();
    let (_, reader) = decrypt_reader(&keys, &senders, Cursor::new(msg)).unwrap();
    let mut input = reader.into_inner();
    assert_eq!(input.position(), input.get_ref().len() as u64);
    input.rewind().unwrap();
    let (_, mut reader) = decrypt_reader(&keys, &senders, input).unwrap();
    reader.read_exact(&mut [0]).unwrap();
    reader.seek(SeekFrom::End(0)).unwrap();
    assert_eq!(
        reader.into_inner().position(),
        (header_len(1) + CHUNK) as u64
    );
}

#[test]
fn buffered_plaintext_reads_share_the_seek_position() {
    let keys = [SecretKey::generate(NOW, EXP).unwrap()];
    let recipients = [first_recipient(&keys[0])];
    let senders = [keys[0].identity()];
    let mut body = vec![b'x'; CHUNK - 3];
    let start = body.len() as u64;
    body.extend_from_slice(b"first\nlast");
    let mut msg = Vec::new();
    encrypt(
        &keys[0],
        &recipients,
        Padding::none(),
        body.as_slice(),
        &mut msg,
    )
    .unwrap();
    let (_, mut reader) = decrypt_reader(&keys, &senders, Cursor::new(msg)).unwrap();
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
fn reader_seeks_in_plaintext_and_only_rereads_requested_chunks() {
    let keys = [SecretKey::generate(NOW, EXP).unwrap()];
    let recipients = [first_recipient(&keys[0])];
    let senders = [keys[0].identity()];
    let body: Vec<_> = (0..=250u8).cycle().take(2 * CHUNK + 23).collect();
    let mut msg = b"prefix".to_vec();
    encrypt(
        &keys[0],
        &recipients,
        Padding::none(),
        body.as_slice(),
        &mut msg,
    )
    .unwrap();
    let mut input = Counted(Cursor::new(msg), 0);
    input.0.set_position(6);
    let (matched, mut reader) = decrypt_reader(&keys, &senders, &mut input).unwrap();
    assert_eq!(matched.sender, senders[0]);
    assert_eq!(matched.recipient, recipients[0]);
    assert_eq!(reader.payload_len(), body.len() as u64);
    assert_eq!(reader.stream_position().unwrap(), 0);
    assert!(reader.seek(SeekFrom::Current(-1)).is_err());
    assert_eq!(reader.read(&mut []).unwrap(), 0);
    let start = 2 * CHUNK - 3;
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
    // Header + trailer on open, plus 3 subtree certs, chunk 1, and chunk 2 (chunk 0 was never read).
    assert_eq!(
        input.1,
        header_len(1) + TRAILER + 3 * SUBTREE_CERT + CHUNK_HEADER + CHUNK + CHUNK_HEADER + 23
    );

    let mut msg = Vec::new();
    encrypt(
        &keys[0],
        &recipients,
        Padding::none(),
        io::empty(),
        &mut msg,
    )
    .unwrap();
    let (_, mut empty) = decrypt_reader(&keys, &senders, Cursor::new(msg)).unwrap();
    assert_eq!(empty.payload_len(), 0);
    assert_eq!(empty.read(&mut buf).unwrap(), 0);
}

#[test]
fn authentication_failures_are_opaque_and_release_nothing() {
    let sender = SecretKey::generate(NOW, EXP).unwrap();
    let receivers = [SecretKey::generate(NOW, EXP).unwrap()];
    let senders = [sender.identity()];
    let recipients = [first_recipient(&receivers[0]), first_recipient(&sender)];
    let mut msg = Vec::new();
    encrypt(
        &sender,
        &recipients,
        Padding::none(),
        b"payload".as_slice(),
        &mut msg,
    )
    .unwrap();
    let reject = |keys: &[SecretKey], acceptable: &[Identity], data: &[u8]| {
        assert!(matches!(
            decrypt_reader(keys, acceptable, Cursor::new(data)),
            Err(Error::InvalidMessage)
        ));
        assert!(matches!(
            authenticate(keys, acceptable, data),
            Err(Error::InvalidMessage)
        ));
        let mut output = Vec::new();
        assert!(matches!(
            decrypt(keys, acceptable, data, &mut output),
            Err(Error::InvalidMessage)
        ));
        assert!(output.is_empty());
    };
    reject(&[], &senders, &msg);
    reject(&receivers, &[], &msg);
    reject(&receivers, &[receivers[0].identity()], &msg);
    reject(&[SecretKey::generate(NOW, EXP).unwrap()], &senders, &msg);
    let body = header_len(2);
    for n in [
        0,
        1,
        COMMITMENT - 1,
        COMMITMENT,
        PREFIX - 1,
        body - 1,
        body,
        msg.len() - 1,
    ] {
        reject(&receivers, &senders, &msg[..n]);
    }
    for i in [
        0,
        COMMITMENT,
        PREFIX - 16,
        PREFIX,
        PREFIX + 1960,
        PREFIX + 2024,
        PREFIX + 2088,
        header_len(1),
        body - 1,
    ] {
        msg[i] ^= 1;
        reject(&receivers, &senders, &msg);
        msg[i] ^= 1;
    }
    for i in [body, msg.len() - 1] {
        msg[i] ^= 1;
        assert!(matches!(
            authenticate(&receivers, &senders, msg.as_slice()),
            Err(Error::InvalidMessage)
        ));
        let mut output = Vec::new();
        assert!(matches!(
            decrypt(&receivers, &senders, msg.as_slice(), &mut output),
            Err(Error::InvalidMessage)
        ));
        assert!(output.is_empty());
        let (_, mut reader) = decrypt_reader(&receivers, &senders, Cursor::new(&msg)).unwrap();
        assert_eq!(
            reader.fill_buf().unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        msg[i] ^= 1;
    }
    msg[PREFIX..body].rotate_left(ENTRY);
    reject(&receivers, &senders, &msg);
}

#[test]
fn verified_prefix_and_independent_range_reads() {
    let keys = [SecretKey::generate(NOW, EXP).unwrap()];
    let recipients = [first_recipient(&keys[0])];
    let senders = [keys[0].identity()];
    let first = vec![7; CHUNK];
    let mut msg = Vec::new();
    encrypt(
        &keys[0],
        &recipients,
        Padding::none(),
        first.as_slice().chain(&[8][..]),
        &mut msg,
    )
    .unwrap();
    // Corrupt chunk 1's ciphertext byte immediately before the trailer.
    let chunk1_byte = msg.len() - TRAILER - 1;
    msg[chunk1_byte] ^= 1;
    let mut output = Vec::new();
    assert!(matches!(
        decrypt(&keys, &senders, msg.as_slice(), &mut output),
        Err(Error::InvalidMessage)
    ));
    assert_eq!(output, first);
    assert!(matches!(
        authenticate(&keys, &senders, msg.as_slice()),
        Err(Error::InvalidMessage)
    ));
    let (_, mut reader) = decrypt_reader(&keys, &senders, Cursor::new(&msg)).unwrap();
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
    let keys = [SecretKey::generate(NOW, EXP).unwrap()];
    let recipients = [first_recipient(&keys[0])];
    let senders = [keys[0].identity()];
    for plain in [b"".as_slice(), b"data"] {
        let mut msg = Vec::new();
        let padding = CHUNK as u64 + 3;
        let minimum = message_len(4, plain.len()) as u64;
        encrypt(
            &keys[0],
            &recipients,
            Padding {
                recipients: PaddingPolicy::Extra(3),
                message: PaddingPolicy::custom(move |n| {
                    assert_eq!(n, minimum);
                    padding
                }),
            },
            plain,
            &mut msg,
        )
        .unwrap();
        assert_eq!(msg.len() as u64, minimum + padding);
        let mut output = Vec::new();
        decrypt(&keys, &senders, msg.as_slice(), &mut output).unwrap();
        assert_eq!(output, plain);
        let end = msg.len() - 1;
        msg[end] ^= 1;
        assert!(matches!(
            authenticate(&keys, &senders, msg.as_slice()),
            Err(Error::InvalidMessage)
        ));
        let (_, mut reader) = decrypt_reader(&keys, &senders, Cursor::new(&msg)).unwrap();
        assert_eq!(reader.fill_buf().unwrap(), plain);
        msg[end] ^= 1;
        msg.push(0);
        for frame in [msg.as_slice(), &msg[..end]] {
            assert!(matches!(
                authenticate(&keys, &senders, frame),
                Err(Error::InvalidMessage)
            ));
            assert!(matches!(
                decrypt_reader(&keys, &senders, Cursor::new(frame)),
                Err(Error::InvalidMessage)
            ));
            let mut out = Vec::new();
            assert!(matches!(
                decrypt(&keys, &senders, frame, &mut out),
                Err(Error::InvalidMessage)
            ));
            assert_eq!(out, plain);
        }
    }
    // Default Padmé padding pads an empty 1-recipient message from 32,247 to 32,768 bytes.
    let mut padme_msg = Vec::new();
    encrypt(
        &keys[0],
        &recipients,
        Padding::default(),
        io::empty(),
        &mut padme_msg,
    )
    .unwrap();
    assert_eq!(padme_msg.len(), 32_768);
    assert_eq!(
        authenticate(&keys, &senders, padme_msg.as_slice())
            .unwrap()
            .payload_len,
        0
    );

    let max_pad = actual_trash::MAX_MESSAGE_LEN - header_len(1) as u64;
    for extra in [max_pad + 1, actual_trash::MAX_MESSAGE_LEN, u64::MAX] {
        assert!(matches!(
            encrypt(
                &keys[0],
                &recipients,
                Padding {
                    recipients: PaddingPolicy::None,
                    message: PaddingPolicy::Extra(extra),
                },
                io::empty(),
                io::sink(),
            ),
            Err(Error::InvalidLength)
        ));
    }
}

#[test]
fn reader_errors_are_distinct_from_a_truncated_message() {
    struct Fault;
    impl Read for Fault {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            Err(io::ErrorKind::UnexpectedEof.into())
        }
    }
    let keys = [SecretKey::generate(NOW, EXP).unwrap()];
    let recipients = [first_recipient(&keys[0])];
    let senders = [keys[0].identity()];
    let mut bytes = Vec::new();
    encrypt(
        &keys[0],
        &recipients,
        Padding::none(),
        b"hello".as_slice(),
        &mut bytes,
    )
    .unwrap();
    for n in [0, 65, PREFIX + 1, header_len(1) + 1, bytes.len() - 1] {
        let prefix = &bytes[..n];
        assert!(matches!(
            authenticate(&keys, &senders, prefix.chain(Fault)),
            Err(Error::Io(e)) if e.kind() == io::ErrorKind::UnexpectedEof
        ));
        assert!(matches!(
            authenticate(&keys, &senders, prefix),
            Err(Error::InvalidMessage)
        ));
    }
}

#[test]
fn maximum_recipient_count_and_empty_body() {
    assert_eq!(actual_trash::MAX_RECIPIENTS, u16::MAX as usize);
    assert_eq!(actual_trash::MAX_PAYLOAD_LEN, 1 << 48);

    // DecryptOptions validates 1..=MAX_RECIPIENTS.
    assert_eq!(
        actual_trash::DecryptOptions::default().max_recipients(),
        actual_trash::MAX_RECIPIENTS
    );
    assert!(matches!(
        actual_trash::DecryptOptions::new().with_max_recipients(0),
        Err(Error::InvalidRecipients)
    ));
    assert!(matches!(
        actual_trash::DecryptOptions::new().with_max_recipients(actual_trash::MAX_RECIPIENTS + 1),
        Err(Error::InvalidRecipients)
    ));

    // Encrypting past 1024 recipients succeeds and round-trips;
    // tightening max_recipients below s rejects opaquely across all receiver APIs.
    let key = SecretKey::generate(NOW, EXP).unwrap();
    let recipients = [first_recipient(&key)];
    let senders = [key.identity()];
    let mut msg = Vec::new();
    encrypt(
        &key,
        &recipients,
        Padding {
            recipients: actual_trash::PaddingPolicy::Extra(1024),
            message: actual_trash::PaddingPolicy::None,
        },
        b"beyond 1024".as_slice(),
        &mut msg,
    )
    .unwrap();
    assert_eq!(msg.len(), PREFIX + 1025 * ENTRY + 11);

    let mut output = Vec::new();
    let matched = decrypt(
        std::slice::from_ref(&key),
        &senders,
        msg.as_slice(),
        &mut output,
    )
    .unwrap();
    assert_eq!(matched.sender, senders[0]);
    assert_eq!(matched.recipient, recipients[0]);
    assert_eq!(output, b"beyond 1024");

    let exact = actual_trash::DecryptOptions::new()
        .with_max_recipients(1025)
        .unwrap();
    let auth = actual_trash::authenticate_with_options(
        std::slice::from_ref(&key),
        &senders,
        exact,
        msg.as_slice(),
    )
    .unwrap();
    assert_eq!(auth.payload_len, 11);
    let (_, mut reader) = actual_trash::decrypt_reader_with_options(
        std::slice::from_ref(&key),
        &senders,
        exact,
        io::Cursor::new(msg.as_slice()),
    )
    .unwrap();
    let mut range_out = Vec::new();
    reader.read_to_end(&mut range_out).unwrap();
    assert_eq!(range_out, b"beyond 1024");

    let too_tight = actual_trash::DecryptOptions::new()
        .with_max_recipients(1024)
        .unwrap();
    let mut remaining = msg.as_slice();
    assert!(matches!(
        actual_trash::authenticate_with_options(
            std::slice::from_ref(&key),
            &senders,
            too_tight,
            &mut remaining
        ),
        Err(Error::InvalidMessage)
    ));
    // Rejection returns immediately without draining the remainder of the stream.
    assert!(!remaining.is_empty());
    let mut rejected_out = Vec::new();
    assert!(matches!(
        actual_trash::decrypt_with_options(
            std::slice::from_ref(&key),
            &senders,
            too_tight,
            msg.as_slice(),
            &mut rejected_out
        ),
        Err(Error::InvalidMessage)
    ));
    assert!(rejected_out.is_empty());
    assert!(matches!(
        actual_trash::decrypt_reader_with_options(
            std::slice::from_ref(&key),
            &senders,
            too_tight,
            io::Cursor::new(msg.as_slice())
        ),
        Err(Error::InvalidMessage)
    ));

    // Encrypting at the full u16::MAX padded recipient ceiling produces the exact
    // 137,915,783-byte empty header and is rejected when max_recipients < s.
    let mut max_msg = Vec::new();
    encrypt(
        &key,
        &recipients,
        Padding {
            recipients: actual_trash::PaddingPolicy::Extra(actual_trash::MAX_RECIPIENTS as u64 - 1),
            message: actual_trash::PaddingPolicy::None,
        },
        io::empty(),
        &mut max_msg,
    )
    .unwrap();
    assert_eq!(max_msg.len(), PREFIX + actual_trash::MAX_RECIPIENTS * ENTRY);
    let limit_one = actual_trash::DecryptOptions::new()
        .with_max_recipients(1)
        .unwrap();
    let mut input = max_msg.as_slice();
    assert!(matches!(
        actual_trash::authenticate_with_options(&[key], &senders, limit_one, &mut input),
        Err(Error::InvalidMessage)
    ));
    assert!(!input.is_empty());
}

#[test]
fn nested_rayon_calls_do_not_deadlock() {
    use rayon::prelude::*;

    let key = seeded_key(3);
    let recipients = [first_recipient(&key)];
    let senders = [key.identity()];
    let body = vec![0x5a; 2 * CHUNK + 17];
    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(2)
        .build()
        .unwrap();
    pool.install(|| {
        (0..4).into_par_iter().for_each(|_| {
            let mut msg = Vec::new();
            encrypt(
                &key,
                &recipients,
                Padding::none(),
                body.as_slice(),
                &mut msg,
            )
            .unwrap();
            let mut out = Vec::new();
            decrypt(
                std::slice::from_ref(&key),
                &senders,
                msg.as_slice(),
                &mut out,
            )
            .unwrap();
            assert_eq!(out, body);
        });
    });
}

#[track_caller]
fn assert_io_error<T>(result: Result<T, Error>) {
    assert!(matches!(result, Err(Error::Io(e)) if e.kind() == io::ErrorKind::Other));
}

fn check_encryption_scheduled(
    body: &[u8],
    offset: usize,
    read: &[usize],
    write: &[usize],
    ciphertext_read: &[usize],
    output: &[usize],
) {
    let (keys, senders, recipients) = keys();
    let mut msg = vec![0; offset];
    encrypt(
        &keys[0],
        recipients,
        Padding::none(),
        Scheduled::new(body, read),
        Scheduled::new(&mut msg, write),
    )
    .unwrap();
    let mut input = Cursor::new(msg);
    input.set_position(offset as u64);
    let mut out = Vec::new();
    let matched = decrypt(
        keys,
        senders,
        Scheduled::new(&mut input, ciphertext_read),
        Scheduled::new(&mut out, output),
    )
    .unwrap();
    assert_eq!(input.position(), input.get_ref().len() as u64);
    assert!(out == body);
    assert!(matched.sender == senders[0]);
    assert!(matched.recipient == recipients[0]);

    if offset > 0 {
        let raw = input.into_inner();
        assert!(raw[..offset].iter().all(|&b| b == 0));
        let mut zero_based = Cursor::new(&raw[offset..]);
        out.clear();
        let matched = decrypt(
            keys,
            senders,
            Scheduled::new(&mut zero_based, ciphertext_read),
            Scheduled::new(&mut out, output),
        )
        .unwrap();
        assert_eq!(zero_based.position(), (raw.len() - offset) as u64);
        assert!(out == body);
        assert!(matched.sender == senders[0]);
        assert!(matched.recipient == recipients[0]);
    }
}

#[test]
fn reader_recovers_after_a_partial_chunk_read() {
    let (keys, senders, recipients) = keys();
    let body = payload(42, CHUNK + 17);
    let mut msg = Vec::new();
    encrypt(&keys[0], recipients, Padding::none(), &body[..], &mut msg).unwrap();

    for rewind in [false, true] {
        let (input, arm) = FailReadAfter::controlled(&msg);
        let input = Scheduled::new(input, &[0, 307, 4096]);
        let (_, mut reader) = decrypt_reader(keys, senders, input).unwrap();
        assert!(reader.fill_buf().unwrap() == &body[..CHUNK]);
        reader.consume(CHUNK);
        arm(3 * SUBTREE_CERT + CHUNK_HEADER + 7);
        assert_eq!(reader.fill_buf().unwrap_err().kind(), io::ErrorKind::Other);
        assert_eq!(reader.stream_position().unwrap(), CHUNK as u64);

        // Retry in place or revisit the chunk whose cache was partially overwritten.
        if rewind {
            reader.rewind().unwrap();
        }
        let mut out = Vec::new();
        reader.read_to_end(&mut out).unwrap();
        let start = if rewind { 0 } else { CHUNK };
        assert!(out == body[start..]);
        assert_eq!(reader.stream_position().unwrap(), body.len() as u64);
    }
}

#[test]
fn output_operations_propagate_flush_failures() {
    let (keys, senders, recipients) = keys();
    let body = b"payload".as_slice();
    let signature = keys[0].sign(body).unwrap();
    let fail = || Fail::new(Vec::new(), Fault::Flush);
    assert_io_error(verify_reader(senders, body, signature.as_slice(), fail()));
    assert_io_error(encrypt(&keys[0], recipients, Padding::none(), body, fail()));
    let mut msg = Vec::new();
    encrypt(&keys[0], recipients, Padding::none(), body, &mut msg).unwrap();
    assert_io_error(decrypt(keys, senders, msg.as_slice(), fail()));
}

#[test]
fn multichunk_messages_and_signatures_work_across_worker_counts() {
    let (one, four) = pools();
    let (keys, senders, recipients) = keys();
    let enc_body = payload(42, 2 * CHUNK + 17);
    let sig_body = &enc_body[..9 * SEGMENT + 17];
    for (writer, reader) in [(one, four), (four, one)] {
        let mut msg = Vec::new();
        let sig = writer.install(|| {
            encrypt(
                &keys[0],
                recipients,
                Padding::none(),
                &enc_body[..],
                &mut msg,
            )
            .unwrap();
            keys[0].sign(sig_body).unwrap()
        });
        reader.install(|| {
            verify(senders, sig_body, sig.as_slice()).unwrap();
            let mut out = Vec::new();
            decrypt(keys, senders, msg.as_slice(), &mut out).unwrap();
            assert!(out == enc_body);
        });
    }
}

#[test]
fn streaming_round_trips_survive_different_chunk_and_io_boundaries() {
    let body = payload(17, 2 * CHUNK + 1);
    let small = &[0, 307, 17];
    let large = &[CHUNK - 1, 0, CHUNK + 1];
    for workers in [1, 3, 4] {
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(workers)
            .build()
            .unwrap();
        pool.install(|| {
            check_encryption_scheduled(&body, 0, small, large, large, small);
            check_encryption_scheduled(&body, 0, large, small, small, large);
        });
    }
}

#[test]
fn encryption_preserves_lookahead_bytes_and_read_errors() {
    let (keys, senders, recipients) = keys();
    let body = payload(42, 2 * CHUNK + 1);
    pools().1.install(|| {
        for boundary in [CHUNK, 2 * CHUNK] {
            for n in [boundary, boundary + 1] {
                let bytes = &body[..n];
                let input = FailReadAfter::new(bytes, n);
                assert_io_error(encrypt(
                    &keys[0],
                    recipients,
                    Padding::none(),
                    input,
                    io::sink(),
                ));

                // Interrupt the lookahead byte or the following read, then resume.
                let steps = [CHUNK, 0, 1, 0, CHUNK - 1];
                let mut frame = Vec::new();
                encrypt(
                    &keys[0],
                    recipients,
                    Padding::none(),
                    Scheduled::new(bytes, &steps),
                    &mut frame,
                )
                .unwrap();
                let mut out = Vec::new();
                decrypt(keys, senders, frame.as_slice(), &mut out).unwrap();
                assert!(out == bytes);
            }
        }
    });
}

#[test]
fn block_and_chunk_boundaries() {
    let (keys, senders, _) = keys();
    let steps = &[0, 307];
    for len in [0, 1, 15, 16, 17, SEGMENT - 1, SEGMENT, SEGMENT + 1] {
        let body = payload(2, len);
        let mut idx_sig = Vec::new();
        keys[0]
            .sign_indexed(
                Scheduled::new(&body[..], steps),
                Cursor::new(Vec::new()),
                Scheduled::new(&mut idx_sig, steps),
            )
            .unwrap();
        let flat = strip_index(Scheduled::new(idx_sig.as_slice(), steps)).unwrap();
        verify(senders, Scheduled::new(&body[..], steps), flat.as_slice()).unwrap();
        verify(senders, &body[..], flat.as_slice()).unwrap();
        if len == 0 || len == SEGMENT || len == SEGMENT + 1 {
            let sig = keys[0].sign(Scheduled::new(&body[..], steps)).unwrap();
            verify(senders, Scheduled::new(&body[..], steps), sig.as_slice()).unwrap();
            verify(senders, &body[..], sig.as_slice()).unwrap();
        }
        let mut rebuilt = Vec::new();
        index_signature(
            &flat,
            Scheduled::new(&body[..], steps),
            Cursor::new(Vec::new()),
            Scheduled::new(&mut rebuilt, steps),
        )
        .unwrap();
        assert_eq!(rebuilt, idx_sig);
        let mut out = Vec::new();
        verify_stream(
            senders,
            Scheduled::new(&body[..], steps),
            Scheduled::new(idx_sig.as_slice(), steps),
            Scheduled::new(&mut out, steps),
        )
        .unwrap();
        assert!(out == body);
        out.clear();
        verify_reader(
            senders,
            Scheduled::new(&body[..], steps),
            Scheduled::new(idx_sig.as_slice(), steps),
            Scheduled::new(&mut out, steps),
        )
        .unwrap();
        assert!(out == body);
    }
    for len in [0, 1, 15, 16, 17, CHUNK - 1, CHUNK, CHUNK + 1] {
        let body = payload(2, len);
        check_encryption_scheduled(&body, 17, steps, steps, steps, steps);
    }
}

#[test]
fn damaged_messages_boundaries() {
    for (case, fixture) in message_fixtures().iter().enumerate() {
        let end = fixture.frame.len();
        let small = fixture.body.len() < CHUNK;
        for (idx, region) in fixture.boundaries.windows(2).enumerate() {
            let check_reader = small || idx == 0 || region[1] == end;
            let boundary = |at| {
                check_damaged_message(case, &[], 1, at, false, check_reader);
                check_damaged_message(case, &[at], 1, end, false, check_reader);
            };
            boundary(region[0]);
            // On smaller fixtures (< 1 chunk), also test the last byte of every region;
            // on 16-32 MiB fixtures, test the final byte of the last region (trailer/EOF) here
            // and let the cargo-fuzz target explore interior region offsets.
            if region[1] - region[0] > 1 && (small || region[1] == end) {
                boundary(region[1] - 1);
            }
        }
        check_damaged_message(case, &[], 1, end + 1, false, true);
    }
    let case = 9; // Two full chunks, a partial chunk, padding, and trailer.
    let end = message_fixtures()[case].frame.len();
    for parallel in [false, true] {
        check_damaged_message(case, &[], 1, end, parallel, true);
        check_damaged_message(case, &[], 1, end + 17, parallel, true);
        check_damaged_message(case, &[COMMITMENT, PREFIX], 1, end, parallel, true);
        check_damaged_message(
            case,
            &[end - 1, header_len(2) + CHUNK],
            1,
            end,
            parallel,
            true,
        );
        check_damaged_message(case, &[body_end(2, 2 * CHUNK)], 1, end - 1, parallel, true);
    }
}
