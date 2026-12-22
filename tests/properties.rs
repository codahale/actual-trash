#![forbid(unsafe_code)]

use std::io::{self, BufRead, Cursor, Read, Seek, SeekFrom};

use actual_trash::{
    Error, PublicKey, SecretKey, authenticate, authenticate_frame, decrypt, decrypt_frame,
    decrypt_reader, encrypt, encrypt_with_padding, verify, verify_many, verify_many_with_staging,
};
use bolero::{ValueGenerator, one_of, one_value_of, produce, produce_with};
use verified_garbage::hashes::sha3::Shake256;

#[path = "support/fail_read_after.rs"]
mod fail_read_after;
use fail_read_after::FailReadAfter;
#[path = "support/fault.rs"]
mod fault;
use fault::{Fail, Fault};
#[path = "support/layout.rs"]
mod layout;
use layout::*;
#[path = "support/scheduled.rs"]
mod scheduled;
use scheduled::Scheduled;
#[path = "support/short_cases.rs"]
mod short_cases;
use short_cases::short_cases;
#[path = "support/signers.rs"]
mod signers;
use signers::expected_signers;

fn lengths() -> impl ValueGenerator<Output = usize> {
    let boundary = one_value_of([1, 1, 2, 4, 8]).and_then_gen(|n| {
        let len = n * SEGMENT;
        len - 1..=len + 1
    });
    one_of((
        0..65536,
        one_value_of([0, 1, 15, 16, 17, 31, 32, 33, 65536]),
        boundary,
    ))
}

// Map the same relative position into buffers of different lengths.
fn index(position: usize, len: usize) -> usize {
    ((position as u128 * len as u128) >> usize::BITS) as usize
}

// index uses the high bits. Put the first byte there so even a one-byte
// suffix can select positions throughout the buffer.
fn positions() -> impl ValueGenerator<Output = usize> {
    produce::<u32>().map_gen(|n| (n as usize).swap_bytes())
}

// Keep the generated input small enough to shrink and print even for large bodies.
fn payload(seed: u64, len: usize) -> Vec<u8> {
    let mut body = vec![0; len];
    Shake256::digest(&seed.to_le_bytes(), &mut body);
    body
}

// Choose compact schedules together so an early stream cannot consume
// the bytes needed by the others. Each preset takes one byte per stream.
fn schedules<const N: usize>() -> impl ValueGenerator<Output = [Vec<usize>; N]> {
    let short = std::array::from_fn(|_| {
        one_value_of([
            vec![0, 307],
            vec![1, 4096],
            vec![16, 0, 17],
            vec![4096],
            vec![0, 0, 1, 257],
            vec![4096, 0, 1],
        ])
    });
    one_of((short, std::array::from_fn(|_| schedule())))
}

// Zero means Interrupted. Each cycle must allow at least one transfer.
fn schedule() -> impl ValueGenerator<Output = Vec<usize>> {
    let step = (0..4).and_then_gen(|n| if n == 0 { 0..=0 } else { 1..=4096 });
    let steps = produce_with::<Vec<usize>>().len(1..=8).values(step);
    (steps, 1..=4096).map_gen(|(mut steps, transfer)| {
        if steps.iter().all(|&n| n == 0) {
            steps[0] = transfer;
        }
        steps
    })
}

#[track_caller]
fn assert_io_kind<T>(result: Result<T, Error>, kind: io::ErrorKind) {
    assert!(matches!(result, Err(Error::Io(e)) if e.kind() == kind));
}

#[track_caller]
fn assert_io_error<T>(result: Result<T, Error>) {
    assert_io_kind(result, io::ErrorKind::Other);
}

fn keys() -> ([SecretKey; 1], [PublicKey; 1]) {
    let key = SecretKey::from_seed(&[1; 32]).unwrap();
    let public = key.public_key();
    ([key], [public])
}

fn indexed(key: &SecretKey, file: &[u8]) -> Vec<u8> {
    let mut signature = Vec::new();
    key.sign_indexed(file, Cursor::new(Vec::new()), &mut signature)
        .unwrap();
    signature
}

fn check_signature(body: &[u8], sign: &[usize], check: &[usize]) {
    let (keys, public) = keys();
    let sig = keys[0].sign(Scheduled::new(body, sign)).unwrap();
    verify(&public, Scheduled::new(body, check), &sig).unwrap();
    verify(&public, body, &sig).unwrap();
}

fn check_encryption(
    body: &[u8],
    offset: usize,
    read: &[usize],
    write: &[usize],
    ciphertext_read: &[usize],
    output: &[usize],
) {
    let (keys, public) = keys();
    let mut msg = Cursor::new(vec![0; offset]);
    msg.set_position(offset as u64);
    encrypt(
        &keys[0],
        &public,
        Scheduled::new(body, read),
        Scheduled::new(&mut msg, write),
    )
    .unwrap();
    let mut input = msg;
    input.set_position(offset as u64);
    let mut out = Vec::new();
    let matched = decrypt(
        &keys,
        &public,
        Scheduled::new(&mut input, ciphertext_read),
        Scheduled::new(&mut out, output),
    )
    .unwrap();
    assert_eq!(input.position(), input.get_ref().len() as u64);
    assert!(out == body);
    assert!(matched.sender == public[0]);
    assert!(matched.recipient == public[0]);
}

fn check_corruption(body: &[u8], offset: usize, bit: usize) {
    let (keys, public) = keys();
    let mut msg = Cursor::new(vec![0; offset]);
    msg.set_position(offset as u64);
    encrypt(&keys[0], &public, body, &mut msg).unwrap();
    let mut input = msg;
    input.set_position(offset as u64);

    let msg = &mut input.get_mut()[offset..];
    let i = (bit / 8) % msg.len();
    msg[i] ^= 1 << (bit % 8);

    let mut out = Vec::new();
    let result = decrypt(&keys, &public, input, &mut out);
    assert!(matches!(result, Err(Error::InvalidMessage)));
    assert!(out == verified_prefix(body, 1, i), "changed byte {i}");
}

#[test]
fn reader_recovers_after_a_partial_segment_read() {
    let (keys, public) = keys();
    let body = payload(42, SEGMENT + 17);
    let mut msg = Vec::new();
    encrypt(&keys[0], &public, &body[..], Cursor::new(&mut msg)).unwrap();

    for rewind in [false, true] {
        let (input, arm) = FailReadAfter::controlled(&msg);
        let input = Scheduled::new(input, &[0, 307, 4096]);
        let (_, mut reader) = decrypt_reader(&keys, &public, input).unwrap();
        assert!(reader.fill_buf().unwrap() == &body[..SEGMENT]);
        reader.consume(SEGMENT);
        arm(PATH_BYTES + 7);
        assert_eq!(reader.fill_buf().unwrap_err().kind(), io::ErrorKind::Other);
        assert_eq!(reader.stream_position().unwrap(), SEGMENT as u64);

        // Retry in place or revisit the segment whose cache was partially overwritten.
        if rewind {
            reader.rewind().unwrap();
        }
        let mut out = Vec::new();
        reader.read_to_end(&mut out).unwrap();
        let start = if rewind { 0 } else { SEGMENT };
        assert!(out == body[start..]);
        assert_eq!(reader.stream_position().unwrap(), body.len() as u64);
    }
}

#[test]
fn verification_propagates_staging_failures() {
    let (keys, public) = keys();
    let body = b"payload".as_slice();
    let signatures = [keys[0].sign(body).unwrap()];
    assert_io_error(verify_many_with_staging(
        &public,
        body,
        &signatures,
        1,
        Fail::new(Cursor::new(Vec::new()), Fault::Write(3)),
    ));
}

#[test]
fn encryption_propagates_every_output_seek_failure() {
    // Count seeks through tree backfilling, manifest placement and final restoration.
    let (keys, public) = keys();
    let body = b"payload".as_slice();
    let mut baseline = Fail::<Cursor<Vec<u8>>>::default();
    encrypt(&keys[0], &public, body, &mut baseline).unwrap();
    assert!(baseline.seeks > 0);
    for call in 0..baseline.seeks {
        let output = Fail::new(Cursor::new(Vec::new()), Fault::Seek(call));
        assert_io_error(encrypt(&keys[0], &public, body, output));
    }
}

#[test]
fn output_operations_propagate_flush_failures() {
    let (keys, public) = keys();
    let body = b"payload".as_slice();
    let signatures = [keys[0].sign(body).unwrap()];
    let fail = || Fail::new(Cursor::new(Vec::new()), Fault::Flush);
    assert_io_error(verify_many_with_staging(
        &public,
        body,
        &signatures,
        1,
        fail(),
    ));
    assert_io_error(encrypt(&keys[0], &public, body, fail()));
    let mut msg = Vec::new();
    encrypt(&keys[0], &public, body, Cursor::new(&mut msg)).unwrap();
    assert_io_error(decrypt(&keys, &public, Cursor::new(msg), fail()));
}

#[test]
fn multibatch_messages_and_signatures_work_across_worker_counts() {
    let pool = |n| {
        rayon::ThreadPoolBuilder::new()
            .num_threads(n)
            .build()
            .unwrap()
    };
    let one = pool(1);
    let four = pool(4);
    let (keys, public) = keys();
    let body = payload(42, 9 * SEGMENT + 17);
    for (writer, reader) in [(&one, &four), (&four, &one)] {
        let mut msg = Vec::new();
        let sig = writer.install(|| {
            encrypt(&keys[0], &public, &body[..], Cursor::new(&mut msg)).unwrap();
            keys[0].sign(&body[..]).unwrap()
        });
        reader.install(|| {
            verify(&public, &body[..], &sig).unwrap();
            let mut out = Vec::new();
            decrypt(&keys, &public, Cursor::new(&msg), &mut out).unwrap();
            assert!(out == body);
        });
    }
}

#[test]
fn streaming_round_trips_survive_different_batch_and_io_boundaries() {
    let body = payload(17, 6 * SEGMENT + 1);
    let small = &[0, 307, 17];
    let large = &[SEGMENT - 1, 0, SEGMENT + 1];
    for workers in [1, 3, 4] {
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(workers)
            .build()
            .unwrap();
        pool.install(|| {
            check_encryption(&body, 0, small, large, large, small);
            check_encryption(&body, 0, large, small, small, large);
        });
    }
}

#[test]
fn encryption_preserves_probe_bytes_and_read_errors() {
    let (keys, public) = keys();
    let body = payload(42, 4 * SEGMENT + 1);
    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(4)
        .build()
        .unwrap();
    pool.install(|| {
        for boundary in [SEGMENT, 2 * SEGMENT, 4 * SEGMENT] {
            for n in [boundary, boundary + 1] {
                let bytes = &body[..n];
                let input = FailReadAfter::new(bytes, n);
                assert_io_error(encrypt(&keys[0], &public, input, Cursor::new(Vec::new())));

                // Interrupt the probe or the following read, then resume.
                let steps = [SEGMENT, 0, 1, 0, SEGMENT - 1];
                let mut frame = Cursor::new(Vec::new());
                encrypt(&keys[0], &public, Scheduled::new(bytes, &steps), &mut frame).unwrap();
                let mut out = Vec::new();
                decrypt(&keys, &public, frame.get_ref().as_slice(), &mut out).unwrap();
                assert!(out == bytes);
            }
        }
    });
}

#[test]
fn block_and_segment_boundaries() {
    let steps = &[0, 307];
    for len in [0, 1, 15, 16, 17, SEGMENT - 1, SEGMENT, SEGMENT + 1] {
        let body = payload(2, len);
        check_signature(&body, steps, steps);
        for offset in [0, 17] {
            check_encryption(&body, offset, steps, steps, steps, steps);
        }
        check_corruption(&body, 17, len * 8);
    }
}

macro_rules! property {
    ($inputs:expr) => {
        bolero::check!()
            .with_iterations(64)
            .with_generator($inputs)
            .cloned()
    };
}

#[path = "properties/index_io.rs"]
mod index_io;
#[path = "properties/key_text.rs"]
mod key_text;
#[path = "properties/messages.rs"]
mod messages;
#[path = "properties/ranges.rs"]
mod ranges;
#[path = "properties/signatures.rs"]
mod signatures;

#[test]
fn public_key_encoding_is_canonical() {
    let inputs = (produce::<[u8; 32]>(), produce::<usize>(), produce::<u8>());
    property!(inputs).for_each(|(seed, position, replacement)| {
        let key = SecretKey::from_seed(&seed).unwrap().public_key();
        let mut encoded = key.encode().into_bytes();
        assert!(PublicKey::decode(&encoded).unwrap() == key);
        let i = index(position, encoded.len());
        encoded[i] = replacement;
        if let Ok(decoded) = PublicKey::decode(&encoded) {
            assert!(decoded.encode().as_bytes() == encoded);
        }
        encoded[i] = b'=';
        assert!(matches!(
            PublicKey::decode(&encoded),
            Err(Error::InvalidKey)
        ));
    });
}

#[test]
fn first_acceptable_signer() {
    let inputs = (
        produce_with::<Vec<u8>>().len(1..=6).values(1..=4),
        produce::<usize>(),
        produce::<usize>(),
    );
    property!(inputs).for_each(|(others, first, second)| {
        let key = SecretKey::from_seed(&[0; 32]).unwrap();
        let sig = key.sign(io::empty()).unwrap();
        let mut signers: Vec<_> = others
            .into_iter()
            .map(|id| SecretKey::from_seed(&[id; 32]).unwrap().public_key())
            .collect();
        assert!(matches!(
            verify(&[], io::empty(), &sig),
            Err(Error::InvalidKey)
        ));
        assert!(matches!(
            verify(&signers, io::empty(), &sig),
            Err(Error::InvalidSignature)
        ));

        let i = index(first, signers.len() + 1);
        signers.insert(i, key.public_key());
        let j = index(second, signers.len() + 1);
        signers.insert(j, key.public_key());
        let matched = verify(&signers, io::empty(), &sig).unwrap();
        assert!(std::ptr::eq(matched, &signers[i.min(j)]));
    });
}

#[test]
fn signature_thresholds_match_distinct_signer_ids() {
    let inputs = (
        produce_with::<Vec<usize>>().len(1..=6).values(0..3),
        produce_with::<Vec<usize>>().len(0..=8).values(0..3),
    );
    property!(inputs).for_each(|(signer_ids, signature_ids)| {
        let file = b"release".as_slice();
        let keys = [1, 2, 3].map(|id| SecretKey::from_seed(&[id; 32]).unwrap());
        let signed = keys.each_ref().map(|key| key.sign(file).unwrap());
        let signers: Vec<_> = signer_ids.iter().map(|&i| keys[i].public_key()).collect();
        let signatures: Vec<_> = signature_ids.iter().map(|&i| &signed[i]).collect();

        let expected = expected_signers(&signer_ids, &signature_ids);
        for threshold in 0..=expected.len() + 1 {
            let result = verify_many(&signers, file, &signatures, threshold);
            if threshold == 0 || threshold > expected.len() {
                assert!(matches!(result, Err(Error::InvalidSignature)));
            } else {
                let matched = result.unwrap();
                assert_eq!(matched.len(), expected.len());
                for (key, &i) in matched.iter().zip(&expected) {
                    assert!(std::ptr::eq(*key, &signers[i]));
                }
            }
        }
    });
}

#[test]
fn rejects_changed_signatures_and_files() {
    let inputs = (
        lengths(),
        0u8..8,
        positions(),
        produce_with::<Vec<u8>>().len(1..=16),
        produce::<u64>(),
    );
    property!(inputs).for_each(|(len, bit, position, suffix, seed)| {
        let (keys, public) = keys();
        let mut body = payload(seed, len.max(1));
        let mut sig = keys[0].sign(&body[..]).unwrap();
        let rejected = |file: &[u8], signature: &[u8]| {
            matches!(
                verify(&public, file, signature),
                Err(Error::InvalidSignature)
            )
        };

        let i = index(position, sig.len());
        sig[i] ^= 1 << bit;
        assert!(rejected(&body, &sig));
        sig[i] ^= 1 << bit;
        assert!(rejected(&body, &sig[..i]));
        assert!(rejected(&body, &sig[..FLAT - 1]));
        let extended = [sig.as_slice(), &suffix].concat();
        assert!(rejected(&body, &extended[..FLAT + 1]));
        assert!(rejected(&body, &extended));

        let i = index(position, body.len());
        body[i] ^= 1 << bit;
        assert!(rejected(&body, &sig));
        body[i] ^= 1 << bit;
        assert!(rejected(&body[..i], &sig));
        body.extend_from_slice(&suffix);
        assert!(rejected(&body, &sig));
    });
}

#[test]
fn io_errors_never_sign_or_verify_a_prefix() {
    property!(lengths()).for_each(|offset| {
        let (keys, public) = keys();
        let prefix = vec![23; offset];
        let sig = keys[0].sign(&prefix[..]).unwrap();
        let input = || FailReadAfter::new(&prefix, offset);
        assert_io_error(keys[0].sign(input()));
        assert_io_error(verify(&public, input(), &sig));
    });
}

#[test]
fn signcryption_propagates_io_failures() {
    let inputs = (lengths(), positions());
    property!(inputs).for_each(|(offset, wire)| {
        let (keys, public) = keys();
        let body = payload(23, offset + 1);
        let mut msg = Vec::new();
        encrypt(&keys[0], &public, &body[..], Cursor::new(&mut msg)).unwrap();
        let cut = if offset == 0 {
            0
        } else {
            index(wire, msg.len())
        };
        let input = FailReadAfter::new(&body, offset);
        assert_io_error(encrypt(&keys[0], &public, input, Cursor::new(Vec::new())));
        assert_io_error(encrypt(
            &keys[0],
            &public,
            &body[..],
            Fail::new(Cursor::new(Vec::new()), Fault::Write(cut)),
        ));
        let mut output = Fail::new(Cursor::new(Vec::new()), Fault::Write(offset));
        assert_io_error(decrypt(&keys, &public, Cursor::new(&msg), &mut output));
        assert!(output.inner.get_ref() == &body[..offset]);

        // The final EOF probe can fail after the last partial leaf was written.
        for at in [cut, msg.len()] {
            let mut out = Vec::new();
            let input = FailReadAfter::new(&msg, at);
            assert_io_error(decrypt(&keys, &public, input, &mut out));
            assert!(
                out == verified_prefix(&body, 1, at),
                "read failed at byte {at}"
            );
        }
    });
}

// The byte driver zero-fills exhausted inputs. Select the behavior before
// spending eight bytes on a seed that only changes the payload contents.
#[test]
fn signatures_survive_short_and_interrupted_io() {
    let inputs = (lengths(), schedules::<2>(), produce::<u64>());
    property!(inputs).for_each(|(len, [sign, check], seed)| {
        check_signature(&payload(seed, len), &sign, &check);
    });
}

#[test]
fn encryption_survives_short_and_interrupted_io() {
    let inputs = (0usize..256, lengths(), schedules::<4>(), produce::<u64>());
    property!(inputs).for_each(
        |(offset, len, [read, write, ciphertext_read, output], seed)| {
            check_encryption(
                &payload(seed, len),
                offset,
                &read,
                &write,
                &ciphertext_read,
                &output,
            );
        },
    );
}

#[test]
fn corruption_releases_only_authenticated_leaves() {
    let inputs = (
        lengths(),
        produce::<u32>().map_gen(|n| n as usize),
        0usize..256,
        produce::<u64>(),
    );
    property!(inputs).for_each(|(len, bit, offset, seed)| {
        check_corruption(&payload(seed, len), offset, bit);
    });
}

#[test]
fn padded_multirecipient_frames_match_an_independent_layout() {
    let len = (0..7).and_then_gen(|case| match case {
        0..=3 => 0..=64,
        4..=5 => SEGMENT - 1..=SEGMENT + 1,
        _ => 2 * SEGMENT - 1..=2 * SEGMENT + 1,
    });
    let padding = (0..5).and_then_gen(|case| match case {
        0..=3 => 0..=128,
        _ => SEGMENT - 1..=SEGMENT + 1,
    });
    let inputs = (1usize..=3, 0usize..=3, len, padding, produce::<u64>());
    property!(inputs).for_each(|(recipients, dummy_recipients, len, padding, seed)| {
        let sender = SecretKey::from_seed(&[0; 32]).unwrap();
        let mut keys: Vec<_> = (1..=recipients)
            .map(|i| SecretKey::from_seed(&[i as u8; 32]).unwrap())
            .collect();
        let public: Vec<_> = keys.iter().map(SecretKey::public_key).collect();
        let senders = [
            SecretKey::from_seed(&[9; 32]).unwrap().public_key(),
            sender.public_key(),
        ];
        let padded_recipient_count = recipients + dummy_recipients;
        let body = payload(seed, len);
        let minimum = message_len(padded_recipient_count, len);
        let suffix = b"next";
        let mut frame = Vec::with_capacity(minimum + padding + suffix.len());
        encrypt_with_padding(
            &sender,
            &public,
            padded_recipient_count,
            |n| {
                assert_eq!(n, minimum as u64);
                n + padding as u64
            },
            body.as_slice(),
            Cursor::new(&mut frame),
        )
        .unwrap();
        assert_eq!(frame.len(), minimum + padding);

        for (key, expected_recipient) in keys.iter().zip(&public) {
            let accepted =
                authenticate(std::slice::from_ref(key), &senders, frame.as_slice()).unwrap();
            assert_eq!(&accepted.identities.sender, &senders[1]);
            assert_eq!(&accepted.identities.recipient, expected_recipient);
            assert_eq!(accepted.payload_len, len as u64);
            let mut out = Vec::new();
            let identities = decrypt(
                std::slice::from_ref(key),
                &senders,
                frame.as_slice(),
                &mut out,
            )
            .unwrap();
            assert_eq!(identities, accepted.identities);
            assert_eq!(out.as_slice(), body.as_slice());
        }

        let first = authenticate(&keys, &senders, frame.as_slice()).unwrap();
        keys.reverse();
        let reordered = authenticate(&keys, &senders, frame.as_slice()).unwrap();
        keys.reverse();
        assert_eq!(first, reordered);
        let outsider = SecretKey::from_seed(&[8; 32]).unwrap();
        assert!(matches!(
            authenticate(&[outsider], &senders, frame.as_slice()),
            Err(Error::InvalidMessage)
        ));
        let mut out = Vec::new();
        assert!(matches!(
            decrypt(&keys[..1], &senders[..1], frame.as_slice(), &mut out),
            Err(Error::InvalidMessage)
        ));
        assert!(out.is_empty());

        let frame_len = frame.len() as u64;
        frame.extend_from_slice(suffix);
        let framed = frame.as_slice();
        let mut input = framed;
        let mut out = Vec::new();
        let identities =
            decrypt_frame(&keys[..1], &senders, &mut input, frame_len, &mut out).unwrap();
        assert_eq!(identities.recipient, public[0].clone());
        assert_eq!(out.as_slice(), body.as_slice());
        assert_eq!(input, suffix);
        let mut input = framed;
        let authenticated =
            authenticate_frame(&keys[..1], &senders, &mut input, frame_len).unwrap();
        assert_eq!(authenticated.payload_len, len as u64);
        assert_eq!(input, suffix);
        for declared in [frame_len - 1, frame_len + 1] {
            let mut out = Vec::new();
            assert!(matches!(
                decrypt_frame(&keys[..1], &senders, framed, declared, &mut out),
                Err(Error::InvalidMessage)
            ));
            assert!(out.is_empty());
            assert!(matches!(
                authenticate_frame(&keys[..1], &senders, framed, declared),
                Err(Error::InvalidMessage)
            ));
        }
    });
}
