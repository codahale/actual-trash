#![forbid(unsafe_code)]

use std::{
    io::{self, BufRead, Cursor, Read, Seek, SeekFrom},
    sync::LazyLock,
};

use actual_trash::{
    Error, Identity, Padding, PaddingPolicy, PublicKeySet, SecretKey, authenticate, decrypt,
    decrypt_reader, encrypt, index_signature, strip_index, verify, verify_reader, verify_stream,
};
use proptest::prelude::*;

mod support;
use support::{
    fail_read_after::FailReadAfter,
    fault::{Fail, Fault},
    fixtures::{indexed, key_ring, keys, payload, pools, pub_set},
    key_text as key_text_support,
    keys::seeded_key,
    layout::*,
    proptest::proptest_config,
    scheduled::Scheduled,
};

fn lengths() -> impl Strategy<Value = usize> {
    let boundary = (prop::sample::select(&[1usize, 1, 2, 4, 8][..]), 0usize..=2)
        .prop_map(|(n, delta)| n * SEGMENT - 1 + delta);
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

#[path = "properties/index_io.rs"]
mod index_io;
#[path = "properties/key_text.rs"]
mod key_text;
#[path = "properties/ranges.rs"]
mod ranges;

fn public_key_inputs() -> impl Strategy<Value = (usize, u8, u8, [u8; 96])> {
    (
        any::<usize>(),
        any::<u8>(),
        0u8..8,
        prop::collection::vec(any::<u8>(), 96).prop_map(|v| v.try_into().unwrap()),
    )
}

#[test]
fn public_key_encoding_is_canonical() {
    proptest!(
        proptest_config(64, file!()),
        |((position, replacement, mode, seed) in public_key_inputs())| {
            let key = if mode == 0 {
                SecretKey::from_slh_seed(&seed).public_key_set().unwrap()
            } else {
                pub_set(usize::from(mode)).clone()
            };
            let mut encoded = key.encode().into_bytes();
            assert!(PublicKeySet::decode(&encoded).unwrap() == key);
            let i = position % encoded.len();
            encoded[i] = replacement;
            if let Ok(decoded) = PublicKeySet::decode(&encoded) {
                assert!(decoded.encode().as_bytes() == encoded);
            }
            encoded[i] = b'=';
            assert!(matches!(
                PublicKeySet::decode(&encoded),
                Err(Error::InvalidKey)
            ));
        }
    );
}

#[test]
fn first_acceptable_signer() {
    let ring = key_ring();
    let flat_sig = ring.secret[0].sign(io::empty()).unwrap();
    let idx_sig = indexed(&ring.secret[0], b"abc");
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

            signers.insert(i, ring.identities[0]);
            signers.insert(j, ring.identities[0]);
            let matched = verify(&signers, file, sig).unwrap();
            assert!(std::ptr::eq(matched, &signers[i.min(j)]));
            let mut out = Vec::new();
            let staged = verify_reader(&signers, file, sig, &mut out).unwrap();
            assert!(std::ptr::eq(staged, &signers[i.min(j)]));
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
    let (keys, senders, _) = keys();
    let fixtures = signed_fixtures();
    let inputs = (0..SIGNED_FIXTURE_LENGTHS.len())
        .prop_flat_map(|case| (Just(case), 0..=SIGNED_FIXTURE_LENGTHS[case]));
    proptest!(proptest_config(64, file!()), |((case, mid) in inputs)| {
        let len = SIGNED_FIXTURE_LENGTHS[case];
        let prefix = &fixtures.bytes[..len];
        let sig = fixtures.flat[case].as_slice();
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
    let ring = key_ring();
    let len = prop_oneof![
        6 => 0usize..=64,
        1 => (CHUNK - 1)..=(CHUNK + 1),
        1 => (2 * CHUNK - 1)..=(2 * CHUNK + 1),
    ];
    let padding = prop_oneof![
        7 => 0usize..=128,
        1 => (CHUNK - 1)..=(CHUNK + 1),
    ];
    let inputs = (
        1usize..=3,
        0usize..=3,
        any::<bool>(),
        len,
        padding,
        any::<u64>(),
    );
    proptest!(
        proptest_config(16, file!()),
        |((recipients, dummy_recipients, parallel, len, padding, seed) in inputs)| {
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
        }
    );
}

#[derive(Clone, Copy, Debug)]
enum KemOp {
    Add {
        seed_id: u8,
        not_before: u64,
        not_after: u64,
    },
    Prune(u64),
    Remove(u8),
}

#[test]
fn multi_kem_rotation_and_pruning_match_window_model() {
    use std::collections::BTreeMap;

    const TIMES: [u64; 9] = [0, 1, 50, 99, 100, 101, 200, u64::MAX - 1, u64::MAX];
    let ts = || prop::sample::select(&TIMES[..]);
    let op = prop_oneof![
        3 => (0u8..6, ts(), ts()).prop_map(|(seed_id, not_before, not_after)| KemOp::Add {
            seed_id,
            not_before,
            not_after,
        }),
        1 => ts().prop_map(KemOp::Prune),
        1 => (0u8..6).prop_map(KemOp::Remove),
    ];
    let inputs = (prop::collection::vec(op, 1..=8), ts());
    let sender = &key_ring().secret[0];
    let senders = [sender.identity()];

    proptest!(
        proptest_config(16, file!()),
        |((ops, now) in inputs)| {
            let mut sk = SecretKey::from_slh_seed(&[0x51; 96]);
            // Model maps seed_id -> (not_before, not_after, kem_key_hash).
            let mut model: BTreeMap<u8, (u64, u64, [u8; 64])> = BTreeMap::new();

            for op in ops {
                match op {
                    KemOp::Add {
                        seed_id,
                        not_before,
                        not_after,
                    } => {
                        let seed = [seed_id.wrapping_add(10); 64];
                        let res = sk.add_kem_seed(&seed, not_before, not_after);
                        let valid_window = not_before < not_after;
                        let duplicate = model.contains_key(&seed_id);
                        if valid_window && !duplicate {
                            let kpk = res.unwrap();
                            model.insert(seed_id, (not_before, not_after, *kpk.kem_key_hash()));
                        } else {
                            assert!(matches!(res, Err(Error::InvalidKey)));
                        }
                    }
                    KemOp::Prune(t) => {
                        let expected_removed = model
                            .values()
                            .filter(|&&(_, not_after, _)| not_after <= t)
                            .count();
                        model.retain(|_, &mut (_, not_after, _)| not_after > t);
                        assert_eq!(sk.prune_expired(t), expected_removed);
                    }
                    KemOp::Remove(seed_id) => {
                        if let Some((_, _, hash)) = model.remove(&seed_id) {
                            assert!(sk.remove_kem_key(&hash).unwrap());
                            assert!(!sk.remove_kem_key(&hash).unwrap());
                        } else {
                            assert!(!sk.remove_kem_key(&[seed_id; 64]).unwrap());
                        }
                    }
                }
                assert_eq!(sk.kem_key_count(), model.len());
            }

            let pks = sk.public_key_set().unwrap();
            assert_eq!(PublicKeySet::decode(pks.encode().as_bytes()).unwrap(), pks);
            assert_eq!(pks.kem_keys().len(), model.len());

            let active_from_sk = sk.active_recipients(now).unwrap();
            let active_from_pks = pks.active_recipients(now);
            let expected_active = model
                .values()
                .filter(|&&(nb, na, _)| nb <= now && now < na)
                .count();
            assert_eq!(active_from_sk.len(), expected_active);
            assert_eq!(active_from_pks.len(), expected_active);
            for rec in &active_from_pks {
                assert!(active_from_sk.contains(rec));
            }

            if !active_from_pks.is_empty() {
                let mut frame = Vec::new();
                encrypt(
                    sender,
                    &active_from_pks,
                    Padding::none(),
                    b"rotated-kem".as_slice(),
                    &mut frame,
                )
                .unwrap();
                let mut out = Vec::new();
                let matched = decrypt(
                    std::slice::from_ref(&sk),
                    &senders,
                    frame.as_slice(),
                    &mut out,
                )
                .unwrap();
                assert_eq!(matched.sender, senders[0]);
                assert!(active_from_pks.contains(&matched.recipient));
                assert_eq!(out, b"rotated-kem");

                // Pruning every active key prevents decryption.
                for (_, _, hash) in model.values().filter(|&&(nb, na, _)| nb <= now && now < na) {
                    assert!(sk.remove_kem_key(hash).unwrap());
                }
                out.clear();
                assert!(matches!(
                    decrypt(
                        std::slice::from_ref(&sk),
                        &senders,
                        frame.as_slice(),
                        &mut out,
                    ),
                    Err(Error::InvalidMessage)
                ));
                assert!(out.is_empty());
            }
        }
    );
}

#[test]
fn padme_padding_matches_padme_formula_end_to_end() {
    fn padme_ref(n: u64) -> u64 {
        if n < 2 {
            return n;
        }
        let e = n.ilog2();
        let s = e.ilog2() + 1;
        let z = e - s;
        let mask = (1u64 << z) - 1;
        (n + mask) & !mask
    }

    let ring = key_ring();
    let sender = &ring.secret[0];
    let senders = [sender.identity()];
    let len = prop_oneof![
        5 => 0usize..=64,
        1 => (CHUNK - 1)..=(CHUNK + 1),
    ];
    let inputs = (1usize..=9, len, any::<bool>(), any::<u64>());

    proptest!(
        proptest_config(16, file!()),
        |((recipients, len, use_default, seed) in inputs)| {
            let keys = &ring.secret[1..=recipients];
            let rec_targets = &ring.recipients[1..=recipients];
            let body = payload(seed, len);
            let policy = if use_default {
                Padding::default()
            } else {
                Padding::padme()
            };
            let mut frame = Vec::new();
            encrypt(sender, rec_targets, policy, body.as_slice(), &mut frame).unwrap();

            let padded_recs = padme_ref(recipients as u64) as usize;
            let unpadded_frame = message_len(padded_recs, len) as u64;
            let expected_len = padme_ref(unpadded_frame) as usize;
            assert_eq!(frame.len(), expected_len);

            // Verify first and last real recipients can authenticate and decrypt cleanly.
            for idx in [0, recipients - 1] {
                let auth = authenticate(
                    std::slice::from_ref(&keys[idx]),
                    &senders,
                    frame.as_slice(),
                )
                .unwrap();
                assert_eq!(auth.payload_len, len as u64);
                assert_eq!(auth.identities.recipient, rec_targets[idx]);
                let mut out = Vec::new();
                decrypt(
                    std::slice::from_ref(&keys[idx]),
                    &senders,
                    frame.as_slice(),
                    &mut out,
                )
                .unwrap();
                assert!(out == body);
            }
        }
    );
}
