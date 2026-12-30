use std::{
    assert_matches,
    io::{self, BufRead, Cursor, Read, Seek, SeekFrom},
};

use actual_trash_messages::{
    DecapsulationKey1024, Error, Identity, SigningKey87, authenticate, decrypt, decrypt_reader,
    encrypt, index_signature, sign, sign_indexed, strip_index, verify, verify_reader,
    verify_stream,
};

mod support;
#[path = "support/worker.rs"]
mod worker;
use support::{
    fail_read_after::FailReadAfter,
    fault::{Fail, Fault},
    fixtures::{keys, payload, pools},
    keys::seeded_key,
    layout::{
        CHUNK, CHUNK_HEADER, COMMITMENT, ENTRY, FLAT, MIN_MESSAGE, MIN_PADDED_RECIPIENTS, NODE,
        PREFIX, TRAILER, body_end, header_len, message_len, padded_recipient_count,
    },
    messages::{check_damaged_message, message_fixtures},
    scheduled::Scheduled,
};

fn generate_key() -> (SigningKey87, DecapsulationKey1024) {
    let mut mldsa_seed = [0u8; 32];
    getrandom::fill(&mut mldsa_seed).unwrap();
    let sk = SigningKey87::from_seed(&mldsa_seed).unwrap();
    let mut kem_seed = [0u8; 64];
    getrandom::fill(&mut kem_seed).unwrap();
    let dk = DecapsulationKey1024::from_seed(&kem_seed).unwrap();
    (sk, dk)
}

#[test]
fn generated_key_round_trip() {
    let (sk, dk) = generate_key();
    let vk = sk.verifying_key().clone();
    let id = Identity::from_verifying_key(&vk);
    let ek = dk.encapsulation_key().clone();

    let file = b"some contents".as_slice();
    let sig = sign(&sk, file).unwrap();
    assert_eq!(sig.len(), FLAT);
    assert_ne!(sig, sign(&sk, file).unwrap());
    let senders = [id];
    let verified = verify(&senders, file, sig.as_slice()).unwrap();
    assert_eq!(verified.verifying_key, vk);

    let mut msg = Vec::new();
    encrypt(&sk, &[(id, &ek)], file, &mut msg).unwrap();
    let mut plain = Vec::new();
    let matched = decrypt(&[(id, &dk)], &senders, msg.as_slice(), &mut plain).unwrap();
    assert_eq!(matched.sender, vk);
    assert_eq!(matched.recipient, (id, ek));
    assert_eq!(plain, file);
}

#[test]
fn multiple_recipients_and_chunks() {
    let (sender, _) = generate_key();
    let receivers = [generate_key(), generate_key()];
    let receiver_refs = [
        (
            Identity::from(receivers[0].0.verifying_key()),
            &receivers[0].1,
        ),
        (
            Identity::from(receivers[1].0.verifying_key()),
            &receivers[1].1,
        ),
    ];
    let recipients = [
        (
            Identity::from(receivers[0].0.verifying_key()),
            receivers[0].1.encapsulation_key(),
        ),
        (
            Identity::from(receivers[1].0.verifying_key()),
            receivers[1].1.encapsulation_key(),
        ),
    ];
    let senders = [
        Identity::from(receivers[1].0.verifying_key()),
        Identity::from(sender.verifying_key()),
    ];
    let body: Vec<_> = (0..=250u8).cycle().take(2 * CHUNK + 17).collect();
    let mut msg = Vec::new();
    encrypt(
        &sender,
        &recipients,
        Scheduled::new(&body[..], &[307]),
        &mut msg,
    )
    .unwrap();
    assert_eq!(msg.len(), message_len(MIN_PADDED_RECIPIENTS, body.len()));
    for (i, receiver) in receiver_refs.iter().enumerate() {
        let mut output = Vec::new();
        let matched = decrypt(
            std::slice::from_ref(receiver),
            &senders,
            msg.as_slice(),
            &mut output,
        )
        .unwrap();
        assert_eq!(&matched.sender, sender.verifying_key());
        assert_eq!(
            matched.recipient,
            (recipients[i].0, recipients[i].1.clone())
        );
        assert_eq!(output, body);
    }
    let mut output = Vec::new();
    decrypt(&receiver_refs, &senders, msg.as_slice(), &mut output).unwrap();
    assert_eq!(output, body);
}

#[test]
fn every_recipient_can_decrypt() {
    let (sender, _) = seeded_key(0);
    let senders = [Identity::from(sender.verifying_key())];
    let receivers: Vec<_> = (1..=33).map(seeded_key).collect();
    let receiver_refs: Vec<_> = receivers
        .iter()
        .map(|(sk, dk)| (Identity::from(sk.verifying_key()), dk))
        .collect();
    let recipients: Vec<_> = receivers
        .iter()
        .map(|(sk, dk)| (Identity::from(sk.verifying_key()), dk.encapsulation_key()))
        .collect();
    let body = b"shared message";
    for n in [15, 16, 17, 33] {
        let mut msg = Vec::new();
        encrypt(&sender, &recipients[..n], &body[..], &mut msg).unwrap();
        assert_eq!(
            msg.len(),
            message_len(padded_recipient_count(n), body.len())
        );
        for (i, receiver) in receiver_refs[..n].iter().enumerate() {
            let mut out = Vec::new();
            let matched = decrypt(
                std::slice::from_ref(receiver),
                &senders,
                msg.as_slice(),
                &mut out,
            )
            .unwrap();
            assert_eq!(&matched.sender, sender.verifying_key());
            assert_eq!(
                matched.recipient,
                (recipients[i].0, recipients[i].1.clone())
            );
            assert_eq!(out, body);
        }
    }
}

#[test]
fn reject_invalid_recipient_lists_before_output() {
    let (sk, dk) = generate_key();
    let target = (Identity::from(sk.verifying_key()), dk.encapsulation_key());
    for list in [
        vec![],
        vec![target, target],
        vec![target; actual_trash_messages::MAX_RECIPIENTS + 1],
    ] {
        let mut output = Vec::new();
        assert_matches!(
            encrypt(&sk, &list, io::empty(), &mut output),
            Err(Error::InvalidRecipients)
        );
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
    let (sender, _) = generate_key();
    let (r_sk, r_dk) = generate_key();
    let r_id = Identity::from(r_sk.verifying_key());
    let keys = [(r_id, &r_dk)];
    let senders = [Identity::from(sender.verifying_key())];
    let recipient = (r_id, r_dk.encapsulation_key());
    let mut msg = b"prefix".to_vec();
    encrypt(
        &sender,
        std::slice::from_ref(&recipient),
        &b"data"[..],
        &mut msg,
    )
    .unwrap();
    let end = msg.len();
    let mut input = Counted(Cursor::new(msg), 0);
    input.0.set_position(6);
    let result: actual_trash_messages::Authentication =
        authenticate(&keys, &senders, &mut input).unwrap();
    assert_eq!(&result.identities.sender, sender.verifying_key());
    assert_eq!(
        result.identities.recipient,
        (recipient.0, recipient.1.clone())
    );
    assert_eq!(result.payload_len, 4);
    assert_eq!(input.1, end - 6);
    assert_eq!(input.0.position(), end as u64);
}

#[test]
fn into_inner_preserves_the_ciphertext_position() {
    let (sk, dk) = generate_key();
    let id = Identity::from(sk.verifying_key());
    let keys = [(id, &dk)];
    let recipients = [(id, dk.encapsulation_key())];
    let senders = [id];
    let mut msg = Vec::new();
    encrypt(
        &sk,
        &recipients,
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
        body_end(MIN_PADDED_RECIPIENTS, CHUNK) as u64
    );
}

#[test]
fn buffered_plaintext_reads_share_the_seek_position() {
    let (sk, dk) = generate_key();
    let id = Identity::from(sk.verifying_key());
    let keys = [(id, &dk)];
    let recipients = [(id, dk.encapsulation_key())];
    let senders = [id];
    let mut body = vec![b'x'; CHUNK - 3];
    let start = body.len() as u64;
    body.extend_from_slice(b"first\nlast");
    let mut msg = Vec::new();
    encrypt(&sk, &recipients, body.as_slice(), &mut msg).unwrap();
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
    let (sk, dk) = generate_key();
    let id = Identity::from(sk.verifying_key());
    let keys = [(id, &dk)];
    let recipients = [(id, dk.encapsulation_key())];
    let senders = [id];
    let body: Vec<_> = (0..=250u8).cycle().take(2 * CHUNK + 23).collect();
    let mut msg = b"prefix".to_vec();
    encrypt(&sk, &recipients, body.as_slice(), &mut msg).unwrap();
    let mut input = Counted(Cursor::new(msg), 0);
    input.0.set_position(6);
    let (matched, mut reader) = decrypt_reader(&keys, &senders, &mut input).unwrap();
    assert_eq!(&matched.sender, sk.verifying_key());
    assert_eq!(
        matched.recipient,
        (recipients[0].0, recipients[0].1.clone())
    );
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
    // Header + trailer on open (plus up to 1 lookahead entry when the match is past slot 0),
    // plus both nodes on the path to chunk 1 and the headers and ciphertext
    // of chunks 1 and 2. Chunk 2 reuses the root pair. Chunk 0 was never read.
    let base_reads = header_len(MIN_PADDED_RECIPIENTS)
        + TRAILER
        + 2 * NODE
        + CHUNK_HEADER
        + CHUNK
        + CHUNK_HEADER
        + 23;
    assert!(input.1 == base_reads || input.1 == base_reads + ENTRY);

    let mut msg = Vec::new();
    encrypt(&sk, &recipients, io::empty(), &mut msg).unwrap();
    let (_, mut empty) = decrypt_reader(&keys, &senders, Cursor::new(msg)).unwrap();
    assert_eq!(empty.payload_len(), 0);
    assert_eq!(empty.read(&mut buf).unwrap(), 0);
}

#[test]
fn empty_range_allows_incidental_ciphertext_and_padding_read_ahead() {
    let (sk, dk) = generate_key();
    let senders = [Identity::from(sk.verifying_key())];
    // All ten entries are real recipients. Try each identity to cover the
    // last entry regardless of the sender's random permutation.
    let targets = (0..10)
        .map(|i| (Identity::from_bytes([i; 64]), dk.encapsulation_key()))
        .collect::<Vec<_>>();
    let length = 8_287;
    let mut msg = Vec::new();
    encrypt(&sk, &targets, vec![42; length].as_slice(), &mut msg).unwrap();
    assert_eq!(msg.len(), 38_912);
    let padding = body_end(10, length);
    assert_eq!(header_len(14), padding + 108);
    msg[padding] ^= 1;
    let mut last = 0;
    for (id, _) in targets {
        let keys = [(id, &dk)];
        let mut input = Counted(Cursor::new(msg.clone()), 0);
        let (_, mut reader) = decrypt_reader(&keys, &senders, &mut input).unwrap();
        let opened = reader.get_ref().1;
        reader.seek(SeekFrom::End(0)).unwrap();
        assert_eq!(reader.read(&mut [0]).unwrap(), 0);
        assert_eq!(reader.get_ref().1, opened);
        if opened == header_len(14) + TRAILER {
            last += 1;
            // Padding read-ahead neither authenticates it nor changes the
            // checks required when this chunk is later requested.
            reader.rewind().unwrap();
            assert_eq!(reader.fill_buf().unwrap(), vec![42; length]);
            assert_matches!(
                authenticate(&keys, &senders, msg.as_slice()),
                Err(Error::InvalidMessage)
            );
        } else {
            assert_eq!(opened, header_len(10) + TRAILER);
        }
    }
    assert_eq!(last, 1);
}

#[test]
fn decrypt_reader_caps_recipient_search_to_largest_fitting_count() {
    let (sk, dk) = generate_key();
    let (other_sk, other_dk) = generate_key();
    let id = Identity::from(sk.verifying_key());
    let other_id = Identity::from(other_sk.verifying_key());
    let recipients = [(id, dk.encapsulation_key())];
    let senders = [id];
    let mut msg = Vec::new();
    encrypt(&sk, &recipients, io::empty(), &mut msg).unwrap();
    assert_eq!(msg.len(), MIN_MESSAGE);

    // For a 24,576-byte frame, at most s = 8 recipients fit; recipient search
    // must stop at 8 entries instead of reading into the body.
    let mut input = Counted(Cursor::new(msg), 0);
    assert!(matches!(
        decrypt_reader(&[(other_id, &other_dk)], &senders, &mut input),
        Err(Error::InvalidMessage)
    ));
    assert_eq!(input.1, header_len(MIN_PADDED_RECIPIENTS));
}

#[test]
fn authentication_failures_are_opaque_and_release_nothing() {
    let (sender, sender_dk) = generate_key();
    let (r_sk, r_dk) = generate_key();
    let (other_sk, other_dk) = generate_key();
    let sender_id = Identity::from(sender.verifying_key());
    let r_id = Identity::from(r_sk.verifying_key());
    let other_id = Identity::from(other_sk.verifying_key());
    let receivers = [(r_id, &r_dk)];
    let senders = [sender_id];
    let recipients = [
        (r_id, r_dk.encapsulation_key()),
        (sender_id, sender_dk.encapsulation_key()),
    ];
    let mut msg = Vec::new();
    encrypt(&sender, &recipients, b"payload".as_slice(), &mut msg).unwrap();
    let reject =
        |keys: &[(Identity, &DecapsulationKey1024)], acceptable: &[Identity], data: &[u8]| {
            assert!(matches!(
                decrypt_reader(keys, acceptable, Cursor::new(data)),
                Err(Error::InvalidMessage)
            ));
            assert_matches!(
                authenticate(keys, acceptable, data),
                Err(Error::InvalidMessage)
            );
            let mut output = Vec::new();
            assert_matches!(
                decrypt(keys, acceptable, data, &mut output),
                Err(Error::InvalidMessage)
            );
            assert!(output.is_empty());
        };
    reject(&[], &senders, &msg);
    reject(&receivers, &[], &msg);
    reject(&receivers, &[r_id], &msg);
    reject(&[(other_id, &other_dk)], &senders, &msg);
    let body = header_len(MIN_PADDED_RECIPIENTS);
    for n in [
        0,
        1,
        COMMITMENT - 1,
        COMMITMENT,
        PREFIX - 1,
        body - 1,
        body,
        body + 6,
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
    for i in [body, body + CHUNK_HEADER + 6] {
        msg[i] ^= 1;
        assert_matches!(
            authenticate(&receivers, &senders, msg.as_slice()),
            Err(Error::InvalidMessage)
        );
        let mut output = Vec::new();
        assert_matches!(
            decrypt(&receivers, &senders, msg.as_slice(), &mut output),
            Err(Error::InvalidMessage)
        );
        if i == body {
            assert!(output.is_empty());
        }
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
fn damaged_chunk_rejects_whole_message_and_isolates_range_reads() {
    let (sk, dk) = generate_key();
    let id = Identity::from(sk.verifying_key());
    let keys = [(id, &dk)];
    let recipients = [(id, dk.encapsulation_key())];
    let senders = [id];
    let first = vec![7; CHUNK];
    let mut msg = Vec::new();
    encrypt(&sk, &recipients, first.as_slice().chain(&[8][..]), &mut msg).unwrap();
    // Corrupt chunk 1's ciphertext byte.
    let chunk1_byte = header_len(MIN_PADDED_RECIPIENTS) + CHUNK_HEADER + CHUNK + CHUNK_HEADER;
    msg[chunk1_byte] ^= 1;
    let mut output = Vec::new();
    assert_matches!(
        decrypt(&keys, &senders, msg.as_slice(), &mut output),
        Err(Error::InvalidMessage)
    );
    assert_matches!(
        authenticate(&keys, &senders, msg.as_slice()),
        Err(Error::InvalidMessage)
    );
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
fn padme_padding_and_exact_frame_boundaries() {
    let (sk, dk) = generate_key();
    let id = Identity::from(sk.verifying_key());
    let keys = [(id, &dk)];
    let recipients = [(id, dk.encapsulation_key())];
    let senders = [id];
    for plain in [b"".as_slice(), b"data", &[0x5a; 206]] {
        let mut msg = Vec::new();
        encrypt(&sk, &recipients, plain, &mut msg).unwrap();
        assert_eq!(msg.len(), MIN_MESSAGE);
        assert_eq!(msg.len(), message_len(MIN_PADDED_RECIPIENTS, plain.len()));
        let mut output = Vec::new();
        decrypt(&keys, &senders, msg.as_slice(), &mut output).unwrap();
        assert_eq!(output, plain);
        if plain.len() < 206 {
            // Corrupting trailing padding fails whole-message checks while DecryptReader skips it.
            let pad_pos = body_end(MIN_PADDED_RECIPIENTS, plain.len());
            msg[pad_pos] ^= 1;
            assert_matches!(
                authenticate(&keys, &senders, msg.as_slice()),
                Err(Error::InvalidMessage)
            );
            let (_, mut reader) = decrypt_reader(&keys, &senders, Cursor::new(&msg)).unwrap();
            let mut range_out = Vec::new();
            reader.read_to_end(&mut range_out).unwrap();
            assert_eq!(range_out, plain);
            msg[pad_pos] ^= 1;
        }
        let end = msg.len() - 1;
        msg.push(0);
        for frame in [msg.as_slice(), &msg[..end]] {
            assert_matches!(
                authenticate(&keys, &senders, frame),
                Err(Error::InvalidMessage)
            );
            assert!(matches!(
                decrypt_reader(&keys, &senders, Cursor::new(frame)),
                Err(Error::InvalidMessage)
            ));
            let mut out = Vec::new();
            assert_matches!(
                decrypt(&keys, &senders, frame, &mut out),
                Err(Error::InvalidMessage)
            );
        }
    }

    // 1-chunk (1 MiB) and 2-chunk (1 MiB + 1) messages land in the same Padmé bucket.
    let mut single = Vec::new();
    let mut multi = Vec::new();
    encrypt(
        &sk,
        &recipients,
        io::repeat(1).take(CHUNK as u64),
        &mut single,
    )
    .unwrap();
    encrypt(
        &sk,
        &recipients,
        io::repeat(1).take(CHUNK as u64 + 1),
        &mut multi,
    )
    .unwrap();
    assert_eq!(single.len(), 1_081_344);
    assert_eq!(multi.len(), 1_081_344);
}

#[test]
fn reader_errors_are_distinct_from_a_truncated_message() {
    struct Fault;
    impl Read for Fault {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            Err(io::ErrorKind::UnexpectedEof.into())
        }
    }
    let (sk, dk) = generate_key();
    let id = Identity::from(sk.verifying_key());
    let keys = [(id, &dk)];
    let recipients = [(id, dk.encapsulation_key())];
    let senders = [id];
    let mut bytes = Vec::new();
    encrypt(&sk, &recipients, b"hello".as_slice(), &mut bytes).unwrap();
    for n in [
        0,
        65,
        PREFIX + 1,
        header_len(MIN_PADDED_RECIPIENTS) + 1,
        bytes.len() - 1,
    ] {
        let prefix = &bytes[..n];
        assert_matches!(
            authenticate(&keys, &senders, prefix.chain(Fault)),
            Err(Error::Io(e)) if e.kind() == io::ErrorKind::UnexpectedEof
        );
        assert_matches!(
            authenticate(&keys, &senders, prefix),
            Err(Error::InvalidMessage)
        );
    }
}

#[test]
fn maximum_recipient_count() {
    assert_eq!(actual_trash_messages::MAX_RECIPIENTS, 1 << 12);
    assert_eq!(actual_trash_messages::MAX_PAYLOAD_LEN, 1 << 48);
    assert_eq!(actual_trash_messages::MAX_MESSAGE_LEN, 65 * (1 << 42));

    // 9 real recipients pad to s = 10 across encrypt, decrypt, authenticate, and decrypt_reader.
    let (sk, _) = generate_key();
    let id = Identity::from(sk.verifying_key());
    let dks: Vec<_> = (0u8..9)
        .map(|i| DecapsulationKey1024::from_seed(&[200 + i; 64]).unwrap())
        .collect();
    let recipients: Vec<_> = dks.iter().map(|dk| (id, dk.encapsulation_key())).collect();
    let receiver = [(id, &dks[0])];
    let senders = [id];
    let mut msg = Vec::new();
    encrypt(&sk, &recipients, b"nine recips".as_slice(), &mut msg).unwrap();
    assert_eq!(msg.len(), message_len(10, 11));

    let mut output = Vec::new();
    let matched = decrypt(&receiver, &senders, msg.as_slice(), &mut output).unwrap();
    assert_eq!(&matched.sender, sk.verifying_key());
    assert_eq!(
        matched.recipient,
        (recipients[0].0, recipients[0].1.clone())
    );
    assert_eq!(output, b"nine recips");

    let auth = authenticate(&receiver, &senders, msg.as_slice()).unwrap();
    assert_eq!(auth.payload_len, 11);
    let (_, mut reader) =
        decrypt_reader(&receiver, &senders, io::Cursor::new(msg.as_slice())).unwrap();
    let mut range_out = Vec::new();
    reader.read_to_end(&mut range_out).unwrap();
    assert_eq!(range_out, b"nine recips");
}

#[test]
fn nested_rayon_calls_do_not_deadlock() {
    use rayon::prelude::*;

    worker::run(2, || {
        let (sk, dk) = seeded_key(3);
        let id = Identity::from(sk.verifying_key());
        let receiver = [(id, &dk)];
        let recipients = [(id, dk.encapsulation_key())];
        let senders = [id];
        let body = vec![0x5a; 2 * CHUNK + 17];
        (0..4).into_par_iter().for_each(|_| {
            let mut msg = Vec::new();
            encrypt(&sk, &recipients, body.as_slice(), &mut msg).unwrap();
            let mut out = Vec::new();
            decrypt(&receiver, &senders, msg.as_slice(), &mut out).unwrap();
            assert_eq!(out, body);
        });
    })
    .unwrap();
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
    let (sk, receivers, senders, recipients) = keys();
    let expected_recipient = (recipients[0].0, recipients[0].1.clone());
    let mut msg = vec![0; offset];
    encrypt(
        sk,
        recipients,
        Scheduled::new(body, read),
        Scheduled::new(&mut msg, write),
    )
    .unwrap();
    let mut input = Cursor::new(msg);
    input.set_position(offset as u64);
    let mut out = Vec::new();
    let matched = decrypt(
        receivers,
        senders,
        Scheduled::new(&mut input, ciphertext_read),
        Scheduled::new(&mut out, output),
    )
    .unwrap();
    assert_eq!(input.position(), input.get_ref().len() as u64);
    assert!(out == body);
    assert_eq!(&matched.sender, sk.verifying_key());
    assert!(matched.recipient == expected_recipient);

    if offset > 0 {
        let raw = input.into_inner();
        assert!(raw[..offset].iter().all(|&b| b == 0));
        let mut zero_based = Cursor::new(&raw[offset..]);
        out.clear();
        let matched = decrypt(
            receivers,
            senders,
            Scheduled::new(&mut zero_based, ciphertext_read),
            Scheduled::new(&mut out, output),
        )
        .unwrap();
        assert_eq!(zero_based.position(), (raw.len() - offset) as u64);
        assert!(out == body);
        assert_eq!(&matched.sender, sk.verifying_key());
        assert!(matched.recipient == expected_recipient);
    }
}

#[test]
fn reader_recovers_after_a_partial_chunk_read() {
    let (sk, receivers, senders, recipients) = keys();
    let body = payload(42, CHUNK + 17);
    let mut msg = Vec::new();
    encrypt(sk, recipients, &body[..], &mut msg).unwrap();

    for rewind in [false, true] {
        let (input, arm) = FailReadAfter::controlled(&msg);
        let input = Scheduled::new(input, &[0, 307, 4096]);
        let (_, mut reader) = decrypt_reader(receivers, senders, input).unwrap();
        assert!(reader.fill_buf().unwrap() == &body[..CHUNK]);
        reader.consume(CHUNK);
        // Chunk 1 reuses the root pair. Fail seven bytes into its ciphertext.
        arm(CHUNK_HEADER + 7);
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
    let (sk, receivers, senders, recipients) = keys();
    let body = b"payload".as_slice();
    let signature = sign(sk, body).unwrap();
    let fail = || Fail::new(Vec::new(), Fault::Flush);
    assert_io_error(verify_reader(senders, body, signature.as_slice(), fail()));
    assert_io_error(encrypt(sk, recipients, body, fail()));
    let mut msg = Vec::new();
    encrypt(sk, recipients, body, &mut msg).unwrap();
    assert_io_error(decrypt(receivers, senders, msg.as_slice(), fail()));
}

#[test]
fn multichunk_messages_and_signatures_work_across_worker_counts() {
    let (one, four) = pools();
    let (sk, receivers, senders, recipients) = keys();
    let sig_body = payload(42, 9 * CHUNK + 17);
    let enc_body = &sig_body[..4 * CHUNK + 17];
    for (writer, reader) in [(one, four), (four, one)] {
        let mut msg = Vec::new();
        let sig = writer.install(|| {
            encrypt(sk, recipients, enc_body, &mut msg).unwrap();
            sign(sk, sig_body.as_slice()).unwrap()
        });
        reader.install(|| {
            verify(senders, sig_body.as_slice(), sig.as_slice()).unwrap();
            let mut out = Vec::new();
            decrypt(receivers, senders, msg.as_slice(), &mut out).unwrap();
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
    let (sk, receivers, senders, recipients) = keys();
    let body = payload(42, 2 * CHUNK + 1);
    pools().1.install(|| {
        for boundary in [CHUNK, 2 * CHUNK] {
            for n in [boundary, boundary + 1] {
                let bytes = &body[..n];
                let input = FailReadAfter::new(bytes, n);
                assert_io_error(encrypt(sk, recipients, input, io::sink()));

                // Interrupt the lookahead byte or the following read, then resume.
                let steps = [CHUNK, 0, 1, 0, CHUNK - 1];
                let mut frame = Vec::new();
                encrypt(sk, recipients, Scheduled::new(bytes, &steps), &mut frame).unwrap();
                let mut out = Vec::new();
                decrypt(receivers, senders, frame.as_slice(), &mut out).unwrap();
                assert!(out == bytes);
            }
        }
    });
}

#[test]
fn block_and_chunk_boundaries() {
    let (sk, _, senders, _) = keys();
    let steps = &[0, 307];
    for len in [0, 1, 15, 16, 17, CHUNK - 1, CHUNK, CHUNK + 1] {
        let body = payload(2, len);
        let mut idx_sig = Vec::new();
        sign_indexed(
            sk,
            Scheduled::new(&body[..], steps),
            Cursor::new(Vec::new()),
            Scheduled::new(&mut idx_sig, steps),
        )
        .unwrap();
        let flat = strip_index(Scheduled::new(idx_sig.as_slice(), steps)).unwrap();
        verify(senders, Scheduled::new(&body[..], steps), flat.as_slice()).unwrap();
        verify(senders, &body[..], flat.as_slice()).unwrap();
        if len == 0 || len == CHUNK || len == CHUNK + 1 {
            let sig = sign(sk, Scheduled::new(&body[..], steps)).unwrap();
            verify(senders, Scheduled::new(&body[..], steps), sig.as_slice()).unwrap();
            verify(senders, &body[..], sig.as_slice()).unwrap();
        }
        let mut rebuilt = Vec::new();
        index_signature(
            Scheduled::new(flat.as_slice(), steps),
            Scheduled::new(&body[..], steps),
            Cursor::new(Vec::new()),
            Scheduled::new(&mut rebuilt, steps),
        )
        .unwrap();
        assert_eq!(rebuilt, idx_sig);
        rebuilt.clear();
        index_signature(
            Scheduled::new(idx_sig.as_slice(), steps),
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
                // Small fixtures test every header byte boundary (and the
                // multi-chunk check below tests a large-frame header flip);
                // skip redundant single-threaded 4,096-entry fallback scans on
                // every large fixture's header bytes.
                if small || at >= header_len(MIN_PADDED_RECIPIENTS) {
                    check_damaged_message(case, &[at], 1, end, false, check_reader);
                }
            };
            boundary(region[0]);
            // On smaller fixtures (< 1 chunk), also test the last byte of every region;
            // on multi-chunk fixtures, test the final byte of the last region (trailer/EOF) here
            // and let the cargo-fuzz target explore interior region offsets.
            if region[1] - region[0] > 1 && (small || region[1] == end) {
                boundary(region[1] - 1);
            }
        }
        check_damaged_message(case, &[], 1, end + 1, false, true);
    }
    let case = message_fixtures().len() - 1; // Two full chunks, a partial chunk, padding, and trailer.
    let end = message_fixtures()[case].frame.len();
    for parallel in [false, true] {
        check_damaged_message(case, &[], 1, end, parallel, true);
        check_damaged_message(case, &[], 1, end + 17, parallel, true);
        check_damaged_message(case, &[COMMITMENT, PREFIX], 1, end, parallel, true);
        check_damaged_message(
            case,
            &[end - 1, header_len(MIN_PADDED_RECIPIENTS) + CHUNK],
            1,
            end,
            parallel,
            true,
        );
        check_damaged_message(
            case,
            &[body_end(MIN_PADDED_RECIPIENTS, 2 * CHUNK)],
            1,
            end - 1,
            parallel,
            true,
        );
    }
}

#[test]
fn external_signer_outcomes() {
    for operation in 0..3 {
        for fault in 0..5 {
            support::signatures::check_signer(operation, fault, b"external signer");
        }
    }
}
