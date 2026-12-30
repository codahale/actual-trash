#![forbid(unsafe_code)]

use std::{
    assert_matches,
    io::{self, BufRead, Cursor, Read, Seek, SeekFrom},
    sync::LazyLock,
};

use actual_trash_messages::{
    Error, authenticate, decrypt, decrypt_reader, encrypt, index_signature, sign, sign_indexed,
    strip_index, verify, verify_reader, verify_stream,
};
use proptest::prelude::*;

mod support;
use support::{
    fail_read_after::FailReadAfter,
    fault::{Fail, Fault},
    fixtures::{
        indexed, keys, payload, pools, receiver_pairs, recipient_id, recipient_pairs, test_keys,
    },
    layout::*,
    proptest::proptest_config,
    scheduled::Scheduled,
};

fn lengths() -> impl Strategy<Value = usize> {
    let boundary = (prop::sample::select(&[1usize, 1, 2, 4, 8][..]), 0usize..=2)
        .prop_map(|(n, delta)| n * CHUNK - 1 + delta);
    prop_oneof![
        0usize..=usize::from(u16::MAX),
        prop::sample::select(&[0usize, 1, 15, 16, 17, 31, 32, 33, 65536][..]),
        boundary,
    ]
}

fn chunk_lengths() -> impl Strategy<Value = usize> {
    let boundary = (prop::sample::select(&[1usize, 1, 2][..]), 0usize..=2)
        .prop_map(|(n, delta)| n * CHUNK - 1 + delta);
    prop_oneof![
        0usize..=usize::from(u16::MAX),
        prop::sample::select(&[0usize, 1, 15, 16, 17, 31, 32, 33, 65536][..]),
        boundary,
    ]
}

// Biased offset strategy in 0..=max: hits exact edges, edge ± 1, and interior offsets.
fn boundary_offset(max: usize, edges: &'static [usize]) -> impl Strategy<Value = usize> {
    let exact = prop::sample::select(edges).prop_map(move |e| e.min(max));
    let near = (prop::sample::select(edges), any::<bool>()).prop_map(move |(e, up)| {
        let base = e.min(max);
        if up {
            base.saturating_add(1).min(max)
        } else {
            base.saturating_sub(1)
        }
    });
    prop_oneof![exact, near, 0..=max]
}

fn schedules<const N: usize>() -> impl Strategy<Value = [Vec<usize>; N]> {
    let presets: &'static [&'static [usize]] = &[
        &[0, 307],
        &[1, 4096],
        &[16, 0, 17],
        &[4096],
        &[0, 0, 1, 257],
        &[4096, 0, 1],
    ];
    let short = std::array::from_fn(|_| prop::sample::select(presets).prop_map(<[usize]>::to_vec));
    prop_oneof![short, std::array::from_fn(|_| schedule())]
}

// Zero means Interrupted. Each cycle must allow at least one transfer.
fn schedule() -> impl Strategy<Value = Vec<usize>> {
    let step = prop_oneof![1 => Just(0usize), 3 => 1usize..=4096];
    (prop::collection::vec(step, 1..=8), 1usize..=4096).prop_map(|(mut steps, transfer)| {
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

fn check_signature(body: &[u8], sign_sched: &[usize], check: &[usize], indexed_mode: bool) {
    let (sk, _, senders, _) = keys();
    if !indexed_mode {
        let sig = sign(sk, Scheduled::new(body, sign_sched)).unwrap();
        verify(senders, Scheduled::new(body, check), sig.as_slice()).unwrap();
        verify(senders, body, sig.as_slice()).unwrap();
    } else {
        let mut sig = Vec::new();
        sign_indexed(
            sk,
            Scheduled::new(body, sign_sched),
            Cursor::new(Vec::new()),
            Scheduled::new(&mut sig, check),
        )
        .unwrap();
        let flat = strip_index(Scheduled::new(sig.as_slice(), check)).unwrap();
        let mut rebuilt = Vec::new();
        index_signature(
            Scheduled::new(flat.as_slice(), check),
            Scheduled::new(body, sign_sched),
            Cursor::new(Vec::new()),
            Scheduled::new(&mut rebuilt, check),
        )
        .unwrap();
        assert_eq!(rebuilt, sig);
        rebuilt.clear();
        index_signature(
            Scheduled::new(sig.as_slice(), check),
            Scheduled::new(body, sign_sched),
            Cursor::new(Vec::new()),
            Scheduled::new(&mut rebuilt, check),
        )
        .unwrap();
        assert_eq!(rebuilt, sig);
        let mut out = Vec::new();
        verify_stream(
            senders,
            Scheduled::new(body, check),
            Scheduled::new(sig.as_slice(), sign_sched),
            Scheduled::new(&mut out, check),
        )
        .unwrap();
        assert!(out == body);
        out.clear();
        verify_reader(
            senders,
            Scheduled::new(body, sign_sched),
            Scheduled::new(sig.as_slice(), check),
            Scheduled::new(&mut out, sign_sched),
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
}

#[path = "properties/index_io.rs"]
mod index_io;
#[path = "properties/ranges.rs"]
mod ranges;

#[test]
fn first_acceptable_signer() {
    let fixture_keys = test_keys();
    let flat_sig = sign(&fixture_keys.signing[0], io::empty()).unwrap();
    let idx_sig = indexed(&fixture_keys.signing[0], b"abc");
    let inputs = prop::collection::vec(1u8..=4, 1..=6).prop_flat_map(|others| {
        let len = others.len();
        (0..=len, 0..=len + 1, any::<bool>(), Just(others))
    });
    proptest!(
        proptest_config(64, file!()),
        |((i, j, use_indexed, others) in inputs)| {
            let (file, sig): (&[u8], &[u8]) = if use_indexed {
                (b"abc", &idx_sig)
            } else {
                (b"", flat_sig.as_slice())
            };
            let mut signers: Vec<_> = others
                .into_iter()
                .map(|id| fixture_keys.identities[usize::from(id)])
                .collect();
            assert_matches!(
                verify(&signers, file, sig),
                Err(Error::InvalidSignature)
            );

            signers.insert(i, fixture_keys.identities[0]);
            signers.insert(j, fixture_keys.identities[0]);
            let matched = verify(&signers, file, sig).unwrap();
            assert!(std::ptr::eq(matched.signer, &signers[i.min(j)]));
            assert_eq!(matched.verifying_key, fixture_keys.verifying[0]);
            assert_eq!(matched.file_len, file.len() as u64);
            let mut out = Vec::new();
            let staged = verify_reader(&signers, file, sig, &mut out).unwrap();
            assert!(std::ptr::eq(staged.signer, &signers[i.min(j)]));
            assert_eq!(staged.verifying_key, fixture_keys.verifying[0]);
            assert_eq!(staged.file_len, file.len() as u64);
            assert_eq!(out, file);
        }
    );
}

const SIGNED_FIXTURE_LENGTHS: [usize; 12] = [
    0,
    1,
    15,
    16,
    17,
    32,
    65536,
    CHUNK - 1,
    CHUNK,
    CHUNK + 1,
    2 * CHUNK,
    4 * CHUNK + 1,
];

struct SignedFixtures {
    bytes: Vec<u8>,
    flat: [Vec<u8>; 12],
    indexed: [Vec<u8>; 12],
}

fn signed_fixtures() -> &'static SignedFixtures {
    static FIXTURES: LazyLock<SignedFixtures> = LazyLock::new(|| {
        let (sk, ..) = keys();
        let bytes = payload(23, *SIGNED_FIXTURE_LENGTHS.last().unwrap());
        let indexed_sigs = SIGNED_FIXTURE_LENGTHS.map(|len| indexed(sk, &bytes[..len]));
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
    let (_, _, senders, _) = keys();
    let fixtures = signed_fixtures();
    let inputs = (1..SIGNED_FIXTURE_LENGTHS.len(), any::<bool>()).prop_flat_map(
        move |(case, use_indexed)| {
            let body_len = SIGNED_FIXTURE_LENGTHS[case];
            let sig_len = if use_indexed {
                fixtures.indexed[case].len()
            } else {
                fixtures.flat[case].len()
            };
            (
                Just(case),
                Just(use_indexed),
                0u8..8,
                0..sig_len,
                0..body_len,
                prop::collection::vec(any::<u8>(), 1..=16),
            )
        },
    );
    proptest!(
        proptest_config(64, file!()),
        |((case, use_indexed, bit, sig_i, body_i, suffix) in inputs)| {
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

            sig[sig_i] ^= 1 << bit;
            assert!(rejected(&body, &sig));
            sig[sig_i] ^= 1 << bit;
            // Truncating an indexed signature at FLAT leaves leading tag 1, so every prefix rejects.
            assert!(rejected(&body, &sig[..sig_i]));
            assert!(rejected(&body, &sig[..FLAT - 1]));
            let extended = [sig.as_slice(), &suffix].concat();
            assert!(rejected(&body, &extended[..sig.len() + 1]));
            assert!(rejected(&body, &extended));

            body[body_i] ^= 1 << bit;
            assert!(rejected(&body, &sig));
            body[body_i] ^= 1 << bit;
            assert!(rejected(&body[..body_i], &sig));
            body.extend_from_slice(&suffix);
            assert!(rejected(&body, &sig));
        }
    );
}

#[test]
fn io_errors_never_sign_or_verify_a_prefix() {
    let (sk, _, senders, _) = keys();
    let fixtures = signed_fixtures();
    let inputs = (0..SIGNED_FIXTURE_LENGTHS.len())
        .prop_flat_map(|case| (Just(case), 0..=SIGNED_FIXTURE_LENGTHS[case]));
    proptest!(proptest_config(64, file!()), |((case, mid) in inputs)| {
        let len = SIGNED_FIXTURE_LENGTHS[case];
        let prefix = &fixtures.bytes[..len];
        let sig = fixtures.flat[case].as_slice();
        for at in [mid, len] {
            let input = || FailReadAfter::new(prefix, at);
            assert_io_error(sign(sk, input()));
            assert_io_error(verify(senders, input(), sig));
            assert_io_error(verify_reader(senders, input(), sig, io::sink()));
        }
    });
}

#[test]
fn signcryption_propagates_io_failures() {
    static FIXTURES: LazyLock<Vec<(Vec<u8>, Vec<u8>)>> = LazyLock::new(|| {
        let (sk, _, _, recipients) = keys();
        let max_body = payload(23, 2 * CHUNK + 1);
        [0, 17, CHUNK - 1, CHUNK, CHUNK + 1, 2 * CHUNK + 1]
            .into_iter()
            .map(|len| {
                let body = max_body[..len].to_vec();
                let mut msg = Vec::new();
                encrypt(sk, recipients, body.as_slice(), &mut msg).unwrap();
                (body, msg)
            })
            .collect()
    });
    let (sk, receivers, senders, recipients) = keys();
    let inputs = (0..FIXTURES.len()).prop_flat_map(|case| {
        let (body, msg) = &FIXTURES[case];
        (Just(case), any::<bool>(), 0..=body.len(), 0..msg.len())
    });
    proptest!(
        proptest_config(16, file!()),
        |((case, parallel, offset, cut) in inputs)| {
            let (body, msg) = &FIXTURES[case];
            let pool = if parallel { &pools().1 } else { &pools().0 };

            pool.install(|| {
                // Test encrypt read & write I/O failures (keep encrypt failure checks fast on
                // large bodies by exercising read failure up to `offset` and write failure at `cut`).
                let input = FailReadAfter::new(body, offset);
                assert_io_error(encrypt(sk, recipients, input, io::sink()));
                assert_io_error(encrypt(
                    sk,
                    recipients,
                    body.as_slice(),
                    Fail::new(Vec::new(), Fault::Write(cut)),
                ));

                if !body.is_empty() {
                    let write_at = offset.min(body.len() - 1);
                    let mut output = Fail::new(Vec::new(), Fault::Write(write_at));
                    assert_io_error(decrypt(receivers, senders, msg.as_slice(), &mut output));
                    assert!(output.inner == body[..write_at]);
                }

                // The final EOF probe can fail after the last chunk was written.
                for at in [cut, msg.len()] {
                    let mut out = Vec::new();
                    let input = FailReadAfter::new(msg, at);
                    assert_io_error(decrypt(receivers, senders, input, &mut out));
                    let input = FailReadAfter::new(msg, at);
                    assert_io_error(authenticate(receivers, senders, input));
                }

                // Exercise wire-order error precedence on 3-chunk messages:
                // corrupt chunk 1 (causing inline node 0 verification to fail) and simultaneously
                // fail the read inside chunk 2.
                if body.len() > 2 * CHUNK {
                    let mut bad = msg.clone();
                    let chunk1_ct =
                        header_len(MIN_PADDED_RECIPIENTS) + CHUNK_HEADER + CHUNK + CHUNK_HEADER;
                    let chunk2_start = chunk1_ct + CHUNK + NODE;
                    bad[chunk1_ct] ^= 1;
                    let mut out = Vec::new();
                    let res = decrypt(
                        receivers,
                        senders,
                        FailReadAfter::new(&bad, chunk2_start + 7),
                        &mut out,
                    );
                    assert_matches!(res, Err(Error::InvalidMessage));
                }
            });
        }
    );
}

#[test]
fn signatures_survive_short_and_interrupted_io() {
    let inputs = (
        any::<bool>(),
        any::<bool>(),
        lengths(),
        schedules::<2>(),
        any::<u64>(),
    );
    proptest!(
        proptest_config(16, file!()),
        |((indexed_mode, parallel, len, [sign, check], seed) in inputs)| {
            let pool = if parallel { &pools().1 } else { &pools().0 };
            pool.install(|| check_signature(&payload(seed, len), &sign, &check, indexed_mode));
        }
    );
}

#[test]
fn encryption_survives_short_and_interrupted_io() {
    let inputs = (
        any::<bool>(),
        any::<u8>(),
        chunk_lengths(),
        schedules::<4>(),
        any::<u64>(),
    );
    proptest!(
        proptest_config(16, file!()),
        |((parallel, offset, len, [read, write, ciphertext_read, output], seed) in inputs)| {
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
        }
    );
}

#[test]
fn padded_multirecipient_frames_match_an_independent_layout() {
    let fixture_keys = test_keys();
    let len = prop_oneof![
        5 => 0usize..=140,
        1 => (CHUNK - 1)..=(CHUNK + 1),
        1 => (2 * CHUNK - 1)..=(2 * CHUNK + 1),
    ];
    let inputs = (1usize..=9, any::<bool>(), len, any::<u64>());
    proptest!(
        proptest_config(16, file!()),
        |((recipients, parallel, len, seed) in inputs)| {
            let sender = &fixture_keys.signing[0];
            let receivers = &receiver_pairs()[1..=recipients];
            let rec_targets = &recipient_pairs()[1..=recipients];
            let senders = [fixture_keys.identities[9], fixture_keys.identities[0]];
            let s = padded_recipient_count(recipients);
            let body = payload(seed, len);
            let expected_len = message_len(s, len);
            let suffix = b"next";
            let mut frame = Vec::with_capacity(expected_len + suffix.len());
            let pool = if parallel { &pools().1 } else { &pools().0 };
            pool.install(|| {
                encrypt(sender, rec_targets, body.as_slice(), &mut frame).unwrap();
                assert_eq!(frame.len(), expected_len);

                let check_indices: Vec<usize> = if recipients <= 3 {
                    (0..recipients).collect()
                } else {
                    vec![0, recipients / 2, recipients - 1]
                };
                for idx in check_indices {
                    let receiver = &receivers[idx];
                    let expected_recipient = recipient_id(idx + 1);
                    let accepted =
                        authenticate(std::slice::from_ref(receiver), &senders, frame.as_slice())
                            .unwrap();
                    assert_eq!(&accepted.identities.sender, &fixture_keys.verifying[0]);
                    assert_eq!(accepted.identities.recipient, expected_recipient);
                    assert_eq!(accepted.payload_len, len as u64);
                    let mut out = Vec::new();
                    let identities = decrypt(
                        std::slice::from_ref(receiver),
                        &senders,
                        frame.as_slice(),
                        &mut out,
                    )
                    .unwrap();
                    assert_eq!(identities, accepted.identities);
                    assert_eq!(out.as_slice(), body.as_slice());
                }

                let mut reversed = receivers.to_vec();
                reversed.reverse();
                let first = authenticate(receivers, &senders, frame.as_slice()).unwrap();
                let reordered = authenticate(&reversed, &senders, frame.as_slice()).unwrap();
                assert_eq!(first, reordered);

                if recipients < 9 {
                    assert_matches!(
                        authenticate(&receiver_pairs()[9..10], &senders, frame.as_slice()),
                        Err(Error::InvalidMessage)
                    );
                }
                let mut out = Vec::new();
                assert_matches!(
                    decrypt(&receivers[..1], &senders[..1], frame.as_slice(), &mut out),
                    Err(Error::InvalidMessage)
                );
                assert!(out.is_empty());

                // Trailing bytes after the padded frame must be rejected.
                frame.extend_from_slice(suffix);
                assert_matches!(
                    authenticate(&receivers[..1], &senders, frame.as_slice()),
                    Err(Error::InvalidMessage)
                );
                let mut out = Vec::new();
                assert_matches!(
                    decrypt(&receivers[..1], &senders, frame.as_slice(), &mut out),
                    Err(Error::InvalidMessage)
                );
            });
        }
    );
}

#[test]
fn external_signing() {
    let bodies = prop::collection::vec(any::<u8>(), 0..4096);
    proptest!(proptest_config(16, file!()), |(operation in 0u8..3, fault in 0u8..5, body in bodies)| {
        support::signatures::check_signer(operation, fault, &body);
    });
}
