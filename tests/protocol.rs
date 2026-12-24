use std::io::{self, BufRead, Cursor, Read, Seek, SeekFrom};

use actual_trash::{
    Error, Identity, Padding, PaddingPolicy, Passphrase, PublicKeySet, Recipient, SecretKey,
    authenticate, decrypt, decrypt_reader, encrypt, verify,
};
// cargo bolero instruments all integration binaries, even those without properties.
use bolero as _;

#[path = "support/layout.rs"]
pub mod layout;
use layout::{
    CHUNK, CHUNK_HEADER, COMMITMENT, ENTRY, FLAT, PREFIX, SUBTREE_CERT, TRAILER, header_len,
    message_len,
};
#[path = "support/scheduled.rs"]
mod scheduled;
use scheduled::Scheduled;

const NOW: u64 = 1_750_000_000;
const EXP: u64 = NOW + 365 * 86_400;

fn seeded_key(id: u8) -> SecretKey {
    let mut key = SecretKey::from_slh_seed(&[id; 96]);
    key.add_kem_seed(&[id.wrapping_add(1); 64], NOW, EXP)
        .unwrap();
    key
}

fn first_recipient(key: &SecretKey) -> Recipient {
    key.active_recipients(NOW).unwrap().pop().unwrap()
}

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

    let passphrase = Passphrase::new("café").unwrap();
    let first = key.encrypt(&passphrase).unwrap();
    let second = key.encrypt(&passphrase).unwrap();
    // 238 + 80 = 318 raw bytes -> 424 base64url chars.
    assert_eq!(first.len(), 424);
    assert_ne!(first, second);
    // Raw UTF-8: NFD does not match NFC.
    let nfd = Passphrase::new("cafe\u{301}").unwrap();
    assert!(matches!(
        SecretKey::decrypt(first.as_bytes(), &nfd),
        Err(Error::InvalidKey)
    ));
    let restored = SecretKey::decrypt(format!("{first}\n").as_bytes(), &passphrase).unwrap();
    assert_eq!(restored.identity(), key.identity());
    assert_eq!(restored.kem_key_count(), 1);
    assert_eq!(
        restored.active_recipients(NOW).unwrap(),
        key.active_recipients(NOW).unwrap()
    );
    let file = b"some contents".as_slice();
    let sig = restored.sign(file).unwrap();
    assert_eq!(sig.len(), FLAT);
    assert_ne!(sig, key.sign(file).unwrap());
    verify(&[pks], file, &sig).unwrap();
    verify(&[key.identity()], file, &sig).unwrap();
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
    verify(&[sender_pub], b"signed-only".as_slice(), &sig).unwrap();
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
        .map(|key| {
            let decoded =
                PublicKeySet::decode(key.public_key_set().unwrap().encode().as_bytes()).unwrap();
            decoded.active_recipients(NOW).pop().unwrap()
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
