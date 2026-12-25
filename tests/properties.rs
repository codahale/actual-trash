#![forbid(unsafe_code)]

use std::{
    io::{self, BufRead, Cursor, Read, Seek, SeekFrom},
    sync::{LazyLock, OnceLock},
};

use actual_trash::{
    Error, Identity, Padding, PaddingPolicy, PublicKeySet, Recipient, SecretKey, authenticate,
    decrypt, decrypt_reader, encrypt, index_signature, strip_index, verify, verify_reader,
    verify_stream,
};
use bolero::{ValueGenerator, one_of, one_value_of, produce, produce_with};
use verified_garbage::hashes::sha3::Shake256;

#[path = "support/fail_read_after.rs"]
mod fail_read_after;
use fail_read_after::FailReadAfter;
#[path = "support/fault.rs"]
mod fault;
use fault::{Fail, Fault};
#[path = "support/keys.rs"]
mod keys;
use keys::{first_recipient, seeded_key};
#[path = "support/layout.rs"]
mod layout;
use layout::*;
#[path = "support/scheduled.rs"]
mod scheduled;
use scheduled::Scheduled;
#[path = "support/short_cases.rs"]
mod short_cases;
use short_cases::short_cases;

fn lengths() -> impl ValueGenerator<Output = usize> {
    let boundary = (one_value_of([1u8, 1, 2, 4, 8]), 0u8..=2).map_gen(|(n, delta)| {
        let len = usize::from(n) * SEGMENT;
        len - 1 + usize::from(delta)
    });
    one_of((
        produce::<u16>().map_gen(usize::from),
        one_value_of([0usize, 1, 15, 16, 17, 31, 32, 33, 65536]),
        boundary,
    ))
}

fn chunk_lengths() -> impl ValueGenerator<Output = usize> {
    let boundary = (one_value_of([1u8, 1, 2]), 0u8..=2).map_gen(|(n, delta)| {
        let len = usize::from(n) * CHUNK;
        len - 1 + usize::from(delta)
    });
    one_of((
        produce::<u16>().map_gen(usize::from),
        one_value_of([0usize, 1, 15, 16, 17, 31, 32, 33, 65536]),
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

// Biased compact offset generator in 0..=max: hits exact edges (2 bytes),
// edge ± 1 (2 bytes), and interior offsets (5 bytes).
fn boundary_offset(max: usize, edges: &'static [usize]) -> impl ValueGenerator<Output = usize> {
    let exact = produce::<u8>().map_gen(move |sel| edges[usize::from(sel) % edges.len()].min(max));
    let near = produce::<u8>().map_gen(move |sel| {
        let base = edges[usize::from(sel / 2) % edges.len()].min(max);
        if sel & 1 == 0 {
            base.saturating_sub(1)
        } else {
            base.saturating_add(1).min(max)
        }
    });
    let interior = positions().map_gen(move |pos| index(pos, max + 1));
    one_of((exact, near, interior))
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
    let steps = produce_with::<Vec<(u8, u16)>>()
        .len(1..=8)
        .values((0u8..4, 1u16..=4096));
    (steps, 1u16..=4096).map_gen(|(raw, transfer)| {
        let mut steps: Vec<usize> = raw
            .into_iter()
            .map(|(tag, n)| if tag == 0 { 0 } else { usize::from(n) })
            .collect();
        if steps.iter().all(|&n| n == 0) {
            steps[0] = usize::from(transfer);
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

struct KeyRing {
    secret: [SecretKey; 10],
    identities: [Identity; 10],
    recipients: [Recipient; 10],
}

fn key_ring() -> &'static KeyRing {
    static RING: LazyLock<KeyRing> = LazyLock::new(|| {
        let secret = std::array::from_fn(|i| seeded_key(i as u8));
        let identities = secret.each_ref().map(SecretKey::identity);
        let recipients = secret.each_ref().map(first_recipient);
        KeyRing {
            secret,
            identities,
            recipients,
        }
    });
    &RING
}

fn pub_set(index: usize) -> &'static PublicKeySet {
    static SETS: [OnceLock<PublicKeySet>; 10] = [const { OnceLock::new() }; 10];
    SETS[index].get_or_init(|| key_ring().secret[index].public_key_set().unwrap())
}

fn keys() -> (
    &'static [SecretKey; 1],
    &'static [Identity; 1],
    &'static [Recipient; 1],
) {
    let ring = key_ring();
    (
        ring.secret[1..2].try_into().unwrap(),
        ring.identities[1..2].try_into().unwrap(),
        ring.recipients[1..2].try_into().unwrap(),
    )
}

fn pools() -> &'static (rayon::ThreadPool, rayon::ThreadPool) {
    static POOLS: LazyLock<(rayon::ThreadPool, rayon::ThreadPool)> = LazyLock::new(|| {
        let make = |n| {
            rayon::ThreadPoolBuilder::new()
                .num_threads(n)
                .build()
                .unwrap()
        };
        (make(1), make(4))
    });
    &POOLS
}

fn indexed(key: &SecretKey, file: &[u8]) -> Vec<u8> {
    let mut signature = Vec::new();
    key.sign_indexed(file, Cursor::new(Vec::new()), &mut signature)
        .unwrap();
    signature
}

fn check_signature(body: &[u8], sign: &[usize], check: &[usize], indexed_mode: bool) {
    let (keys, senders, _) = keys();
    if !indexed_mode {
        let sig = keys[0].sign(Scheduled::new(body, sign)).unwrap();
        verify(senders, Scheduled::new(body, check), sig.as_slice()).unwrap();
        verify(senders, body, sig.as_slice()).unwrap();
    } else {
        let mut sig = Vec::new();
        keys[0]
            .sign_indexed(
                Scheduled::new(body, sign),
                Cursor::new(Vec::new()),
                Scheduled::new(&mut sig, check),
            )
            .unwrap();
        let flat = strip_index(Scheduled::new(sig.as_slice(), check)).unwrap();
        let mut rebuilt = Vec::new();
        index_signature(
            &flat,
            Scheduled::new(body, sign),
            Cursor::new(Vec::new()),
            Scheduled::new(&mut rebuilt, check),
        )
        .unwrap();
        assert_eq!(rebuilt, sig);
        let mut out = Vec::new();
        verify_stream(
            senders,
            Scheduled::new(body, check),
            Scheduled::new(sig.as_slice(), sign),
            Scheduled::new(&mut out, check),
        )
        .unwrap();
        assert!(out == body);
        out.clear();
        verify_reader(
            senders,
            Scheduled::new(body, sign),
            Scheduled::new(sig.as_slice(), check),
            Scheduled::new(&mut out, sign),
        )
        .unwrap();
        assert!(out == body);
    }
}

fn check_encryption(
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
fn verification_propagates_staging_failures() {
    let (keys, senders, _) = keys();
    let body = b"payload".as_slice();
    let signature = keys[0].sign(body).unwrap();
    assert_io_error(verify_reader(
        senders,
        body,
        signature.as_slice(),
        Fail::new(Cursor::new(Vec::new()), Fault::Write(3)),
    ));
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
            check_encryption(&body, 0, small, large, large, small);
            check_encryption(&body, 0, large, small, small, large);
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
    let steps = &[0, 307];
    for len in [0, 1, 15, 16, 17, SEGMENT - 1, SEGMENT, SEGMENT + 1] {
        let body = payload(2, len);
        check_signature(&body, steps, steps, false);
        check_signature(&body, steps, steps, true);
    }
    for len in [0, 1, 15, 16, 17, CHUNK - 1, CHUNK, CHUNK + 1] {
        let body = payload(2, len);
        for offset in [0, 17] {
            check_encryption(&body, offset, steps, steps, steps, steps);
        }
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

// Properties that run hedged SLH-DSA-SHAKE-256s signing on every iteration use
// fewer default `cargo test` cases; `BOLERO_RANDOM_ITERATIONS` overrides this
// and weekly libFuzzer runs ignore `.with_iterations(...)`.
macro_rules! signing_property {
    ($inputs:expr) => {
        bolero::check!()
            .with_iterations(16)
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
#[path = "properties/parsers.rs"]
mod parsers;
#[path = "properties/ranges.rs"]
mod ranges;
#[path = "properties/signatures.rs"]
mod signatures;

fn public_key_inputs() -> impl ValueGenerator<Output = (usize, u8, u8, [u8; 96])> {
    // Select edit position, replacement byte, and key mode before the 96-byte seed.
    (positions(), produce::<u8>(), 0u8..8, produce::<[u8; 96]>())
}

#[test]
fn short_inputs_cover_public_key_encoding() {
    let cases = short_cases::<6, _>((positions(), produce::<u8>(), 0u8..8));
    assert!(cases.iter().any(|&(_, _, mode)| mode == 0));
    assert!(cases.iter().any(|&(_, _, mode)| mode > 0));
    assert!(
        cases
            .iter()
            .any(|&(pos, ..)| index(pos, PublicKeySet::MIN_ENCODED_LEN) > 1000)
    );
    assert!(cases.iter().any(|&(_, rep, _)| rep != 0));
}

#[test]
fn public_key_encoding_is_canonical() {
    property!(public_key_inputs()).for_each(|(position, replacement, mode, seed)| {
        let key = if mode == 0 {
            SecretKey::from_slh_seed(&seed).public_key_set().unwrap()
        } else {
            pub_set(usize::from(mode)).clone()
        };
        let mut encoded = key.encode().into_bytes();
        assert!(PublicKeySet::decode(&encoded).unwrap() == key);
        let i = index(position, encoded.len());
        encoded[i] = replacement;
        if let Ok(decoded) = PublicKeySet::decode(&encoded) {
            assert!(decoded.encode().as_bytes() == encoded);
        }
        encoded[i] = b'=';
        assert!(matches!(
            PublicKeySet::decode(&encoded),
            Err(Error::InvalidKey)
        ));
    });
}

#[test]
fn first_acceptable_signer() {
    let ring = key_ring();
    let flat_sig = ring.secret[0].sign(io::empty()).unwrap();
    let idx_sig = indexed(&ring.secret[0], b"abc");
    let inputs = (
        positions(),
        positions(),
        produce::<bool>(),
        produce_with::<Vec<u8>>().len(1..=6).values(1u8..=4),
    );
    property!(inputs).for_each(|(first, second, use_indexed, others)| {
        let (file, sig): (&[u8], &[u8]) = if use_indexed {
            (b"abc", &idx_sig)
        } else {
            (b"", flat_sig.as_slice())
        };
        let mut signers: Vec<_> = others
            .into_iter()
            .map(|id| ring.identities[usize::from(id)])
            .collect();
        assert!(matches!(
            verify::<Identity>(&[], file, sig),
            Err(Error::InvalidKey)
        ));
        assert!(matches!(
            verify(&signers, file, sig),
            Err(Error::InvalidSignature)
        ));

        let i = index(first, signers.len() + 1);
        signers.insert(i, ring.identities[0]);
        let j = index(second, signers.len() + 1);
        signers.insert(j, ring.identities[0]);
        let matched = verify(&signers, file, sig).unwrap();
        assert!(std::ptr::eq(matched, &signers[i.min(j)]));
        let mut out = Vec::new();
        let staged = verify_reader(&signers, file, sig, &mut out).unwrap();
        assert!(std::ptr::eq(staged, &signers[i.min(j)]));
        assert_eq!(out, file);
    });
}

const SIGNED_FIXTURE_LENGTHS: [usize; 12] = [
    0,
    1,
    15,
    16,
    17,
    32,
    65536,
    SEGMENT - 1,
    SEGMENT,
    SEGMENT + 1,
    2 * SEGMENT,
    4 * SEGMENT + 1,
];

struct SignedFixtures {
    bytes: Vec<u8>,
    flat: [Vec<u8>; 12],
    indexed: [Vec<u8>; 12],
}

fn signed_fixtures() -> &'static SignedFixtures {
    static FIXTURES: LazyLock<SignedFixtures> = LazyLock::new(|| {
        let (keys, ..) = keys();
        let bytes = payload(23, *SIGNED_FIXTURE_LENGTHS.last().unwrap());
        let indexed_sigs = SIGNED_FIXTURE_LENGTHS.map(|len| indexed(&keys[0], &bytes[..len]));
        let flat_sigs = indexed_sigs
            .each_ref()
            .map(|sig| strip_index(sig.as_slice()).unwrap().to_vec());
        SignedFixtures {
            bytes,
            flat: flat_sigs,
            indexed: indexed_sigs,
        }
    });
    &FIXTURES
}

#[test]
fn rejects_changed_signatures_and_files() {
    let (_, senders, _) = keys();
    let fixtures = signed_fixtures();
    let inputs = (
        1u8..SIGNED_FIXTURE_LENGTHS.len() as u8,
        0u8..8,
        positions(),
        produce::<bool>(),
        produce_with::<Vec<u8>>().len(1..=16),
    );
    property!(inputs).for_each(|(case, bit, position, use_indexed, suffix)| {
        let case = usize::from(case);
        let len = SIGNED_FIXTURE_LENGTHS[case];
        let mut body = fixtures.bytes[..len].to_vec();
        let mut sig = if use_indexed {
            fixtures.indexed[case].clone()
        } else {
            fixtures.flat[case].clone()
        };
        let rejected = |file: &[u8], signature: &[u8]| {
            matches!(
                verify(senders, file, signature),
                Err(Error::InvalidSignature)
            )
        };

        let i = index(position, sig.len());
        sig[i] ^= 1 << bit;
        assert!(rejected(&body, &sig));
        sig[i] ^= 1 << bit;
        // Truncating an indexed signature at FLAT leaves leading tag 1, so every prefix rejects.
        assert!(rejected(&body, &sig[..i]));
        assert!(rejected(&body, &sig[..FLAT - 1]));
        let extended = [sig.as_slice(), &suffix].concat();
        assert!(rejected(&body, &extended[..sig.len() + 1]));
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
    let (keys, senders, _) = keys();
    let fixtures = signed_fixtures();
    let inputs = (0u8..SIGNED_FIXTURE_LENGTHS.len() as u8, positions());
    property!(inputs).for_each(|(case, pos)| {
        let case = usize::from(case);
        let len = SIGNED_FIXTURE_LENGTHS[case];
        let prefix = &fixtures.bytes[..len];
        let sig = fixtures.flat[case].as_slice();
        let mid = index(pos, len + 1);
        for at in [mid, len] {
            let input = || FailReadAfter::new(prefix, at);
            assert_io_error(keys[0].sign(input()));
            assert_io_error(verify(senders, input(), sig));
            assert_io_error(verify_reader(senders, input(), sig, io::sink()));
        }
    });
}

#[test]
fn signcryption_propagates_io_failures() {
    static FIXTURES: LazyLock<Vec<(Vec<u8>, Vec<u8>)>> = LazyLock::new(|| {
        let (keys, _, recipients) = keys();
        let max_body = payload(23, 2 * CHUNK + 1);
        [0, 17, CHUNK - 1, CHUNK, CHUNK + 1, 2 * CHUNK + 1]
            .into_iter()
            .map(|len| {
                let body = max_body[..len].to_vec();
                let mut msg = Vec::new();
                encrypt(
                    &keys[0],
                    recipients,
                    Padding::none(),
                    body.as_slice(),
                    &mut msg,
                )
                .unwrap();
                (body, msg)
            })
            .collect()
    });
    let (keys, senders, recipients) = keys();
    let inputs = (0u8..6, produce::<bool>(), positions(), positions());
    signing_property!(inputs).for_each(|(case, parallel, body_pos, wire_pos)| {
        let (body, msg) = &FIXTURES[usize::from(case)];
        let offset = index(body_pos, body.len() + 1);
        let cut = index(wire_pos, msg.len());
        let pool = if parallel { &pools().1 } else { &pools().0 };

        pool.install(|| {
            // Test encrypt read & write I/O failures (keep encrypt failure checks fast on
            // large bodies by exercising read failure up to `offset` and write failure at `cut`).
            let input = FailReadAfter::new(body, offset);
            assert_io_error(encrypt(
                &keys[0],
                recipients,
                Padding::none(),
                input,
                io::sink(),
            ));
            assert_io_error(encrypt(
                &keys[0],
                recipients,
                Padding::none(),
                body.as_slice(),
                Fail::new(Vec::new(), Fault::Write(cut)),
            ));

            if !body.is_empty() {
                let write_at = offset.min(body.len() - 1);
                let mut output = Fail::new(Vec::new(), Fault::Write(write_at));
                assert_io_error(decrypt(keys, senders, msg.as_slice(), &mut output));
                assert!(output.inner == body[..write_at]);
            }

            // The final EOF probe can fail after the last chunk was written.
            for at in [cut, msg.len()] {
                let mut out = Vec::new();
                let input = FailReadAfter::new(msg, at);
                assert_io_error(decrypt(keys, senders, input, &mut out));
                assert!(
                    out == verified_prefix(body, 1, at),
                    "read failed at byte {at}"
                );
                let input = FailReadAfter::new(msg, at);
                assert_io_error(authenticate(keys, senders, input));
            }

            // Exercise `Pipeline` `deferred_err` wire-order precedence on 3-chunk messages:
            // corrupt chunk 1 and simultaneously fail the read inside chunk 2.
            if body.len() > 2 * CHUNK {
                let mut bad = msg.clone();
                let chunk1_ct = header_len(1) + CHUNK + 3 * SUBTREE_CERT + CHUNK_HEADER;
                let chunk2_start = chunk1_ct + CHUNK;
                bad[chunk1_ct] ^= 1;
                let mut out = Vec::new();
                let res = decrypt(
                    keys,
                    senders,
                    FailReadAfter::new(&bad, chunk2_start + 7),
                    &mut out,
                );
                assert!(matches!(res, Err(Error::InvalidMessage)));
                assert!(out == body[..CHUNK]);
            }
        });
    });
}

// The byte driver zero-fills exhausted inputs. Select the behavior before
// spending eight bytes on a seed that only changes the payload contents.
#[test]
fn signatures_survive_short_and_interrupted_io() {
    let inputs = (
        produce::<bool>(),
        produce::<bool>(),
        lengths(),
        schedules::<2>(),
        produce::<u64>(),
    );
    signing_property!(inputs).for_each(|(indexed_mode, parallel, len, [sign, check], seed)| {
        let pool = if parallel { &pools().1 } else { &pools().0 };
        pool.install(|| check_signature(&payload(seed, len), &sign, &check, indexed_mode));
    });
}

#[test]
fn encryption_survives_short_and_interrupted_io() {
    let inputs = (
        produce::<bool>(),
        produce::<u8>(),
        chunk_lengths(),
        schedules::<4>(),
        produce::<u64>(),
    );
    signing_property!(inputs).for_each(
        |(parallel, offset, len, [read, write, ciphertext_read, output], seed)| {
            let pool = if parallel { &pools().1 } else { &pools().0 };
            pool.install(|| {
                check_encryption(
                    &payload(seed, len),
                    usize::from(offset),
                    &read,
                    &write,
                    &ciphertext_read,
                    &output,
                );
            });
        },
    );
}

#[test]
fn padded_multirecipient_frames_match_an_independent_layout() {
    let ring = key_ring();
    let len = (0u8..8, produce::<u8>()).map_gen(|(case, raw)| match case {
        0..=5 => usize::from(raw % 65),
        6 => CHUNK - 1 + usize::from(raw % 3),
        _ => 2 * CHUNK - 1 + usize::from(raw % 3),
    });
    let padding = (0u8..8, produce::<u8>()).map_gen(|(case, raw)| match case {
        0..=6 => usize::from(raw % 129),
        _ => CHUNK - 1 + usize::from(raw % 3),
    });
    let inputs = (
        1u8..=3,
        0u8..=3,
        produce::<bool>(),
        len,
        padding,
        produce::<u64>(),
    );
    signing_property!(inputs).for_each(
        |(recipients, dummy_recipients, parallel, len, padding, seed)| {
            let recipients = usize::from(recipients);
            let dummy_recipients = usize::from(dummy_recipients);
            let sender = &ring.secret[0];
            let keys = &ring.secret[1..=recipients];
            let rec_targets = &ring.recipients[1..=recipients];
            let senders = [ring.identities[9], ring.identities[0]];
            let padded_recipient_count = recipients + dummy_recipients;
            let body = payload(seed, len);
            let minimum = message_len(padded_recipient_count, len);
            let suffix = b"next";
            let mut frame = Vec::with_capacity(minimum + padding + suffix.len());
            let pool = if parallel { &pools().1 } else { &pools().0 };
            pool.install(|| {
                encrypt(
                    sender,
                    rec_targets,
                    Padding {
                        recipients: PaddingPolicy::Extra(dummy_recipients as u64),
                        message: PaddingPolicy::custom(move |n| {
                            assert_eq!(n, minimum as u64);
                            padding as u64
                        }),
                    },
                    body.as_slice(),
                    &mut frame,
                )
                .unwrap();
                assert_eq!(frame.len(), minimum + padding);

                for (key, expected_recipient) in keys.iter().zip(rec_targets) {
                    let accepted =
                        authenticate(std::slice::from_ref(key), &senders, frame.as_slice())
                            .unwrap();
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

                static REVERSED_3: LazyLock<[SecretKey; 3]> =
                    LazyLock::new(|| [3u8, 2, 1].map(seeded_key));
                let first = authenticate(keys, &senders, frame.as_slice()).unwrap();
                let reordered =
                    authenticate(&REVERSED_3[3 - recipients..], &senders, frame.as_slice())
                        .unwrap();
                assert_eq!(first, reordered);

                assert!(matches!(
                    authenticate(&ring.secret[8..9], &senders, frame.as_slice()),
                    Err(Error::InvalidMessage)
                ));
                let mut out = Vec::new();
                assert!(matches!(
                    decrypt(&keys[..1], &senders[..1], frame.as_slice(), &mut out),
                    Err(Error::InvalidMessage)
                ));
                assert!(out.is_empty());

                // Trailing bytes after the padded frame must be rejected.
                frame.extend_from_slice(suffix);
                assert!(matches!(
                    authenticate(&keys[..1], &senders, frame.as_slice()),
                    Err(Error::InvalidMessage)
                ));
                let mut out = Vec::new();
                assert!(matches!(
                    decrypt(&keys[..1], &senders, frame.as_slice(), &mut out),
                    Err(Error::InvalidMessage)
                ));
                assert!(out == body);
            });
        },
    );
}

#[test]
fn short_inputs_cover_top_level_properties() {
    // first_acceptable_signer
    let cases = short_cases::<9, _>((positions(), positions(), produce::<bool>()));
    assert!(cases.iter().any(|&(_, _, idx)| !idx));
    assert!(cases.iter().any(|&(_, _, idx)| idx));
    assert!(cases.iter().any(|&(a, b, _)| index(a, 5) < index(b, 5)));
    assert!(cases.iter().any(|&(a, b, _)| index(a, 5) > index(b, 5)));

    // rejects_changed_signatures_and_files
    let cases = short_cases::<9, _>((
        1u8..SIGNED_FIXTURE_LENGTHS.len() as u8,
        0u8..8,
        positions(),
        produce::<bool>(),
    ));
    assert!(
        cases
            .iter()
            .any(|&(case, ..)| SIGNED_FIXTURE_LENGTHS[usize::from(case)] >= SEGMENT - 1)
    );
    assert!(cases.iter().any(|&(.., idx)| !idx));
    assert!(cases.iter().any(|&(.., idx)| idx));

    // signcryption_propagates_io_failures
    let cases = short_cases::<4, _>((0u8..6, produce::<bool>()));
    for c in 0u8..6 {
        assert!(cases.iter().any(|&(case, _)| case == c));
    }
    assert!(cases.iter().any(|&(_, p)| !p));
    assert!(cases.iter().any(|&(_, p)| p));

    // signatures_survive_short_and_interrupted_io
    let cases = short_cases::<5, _>((produce::<bool>(), produce::<bool>(), lengths()));
    for idx in [false, true] {
        for par in [false, true] {
            assert!(cases.iter().any(|&(i, p, _)| i == idx && p == par));
        }
    }
    assert!(cases.iter().any(|&(.., len)| len >= SEGMENT - 1));

    // encryption_survives_short_and_interrupted_io
    let cases = short_cases::<5, _>((produce::<bool>(), produce::<u8>(), chunk_lengths()));
    assert!(cases.iter().any(|&(p, ..)| !p));
    assert!(cases.iter().any(|&(p, ..)| p));
    assert!(cases.iter().any(|&(.., len)| len >= CHUNK - 1));

    // padded_multirecipient_frames_match_an_independent_layout
    let len = (0u8..8, produce::<u8>()).map_gen(|(case, raw)| match case {
        0..=5 => usize::from(raw % 65),
        6 => CHUNK - 1 + usize::from(raw % 3),
        _ => 2 * CHUNK - 1 + usize::from(raw % 3),
    });
    let padding = (0u8..8, produce::<u8>()).map_gen(|(case, raw)| match case {
        0..=6 => usize::from(raw % 129),
        _ => CHUNK - 1 + usize::from(raw % 3),
    });
    let cases = short_cases::<7, _>((1u8..=3, 0u8..=3, produce::<bool>(), len, padding));
    for r in 1u8..=3 {
        assert!(cases.iter().any(|&(rec, ..)| rec == r));
    }
    assert!(cases.iter().any(|&(_, d, ..)| d > 0));
    assert!(cases.iter().any(|&(_, _, _, l, _)| l >= CHUNK - 1));
    assert!(cases.iter().any(|&(_, _, _, _, p)| p >= CHUNK - 1));
}
